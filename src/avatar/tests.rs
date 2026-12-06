//! Avatar tests: image processing (formats, metadata stripping, orientation, limits,
//! malformed input), storage, route authorization at three base paths, and discovery.

use super::*;
use image::{Rgb, RgbImage, Rgba, RgbaImage};
use std::path::Path;

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in bytes {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut body = kind.to_vec();
    body.extend_from_slice(data);
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
    out
}

/// Chunk types of a PNG, in order.
fn png_chunks(png: &[u8]) -> Vec<String> {
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    let mut out = Vec::new();
    let mut i = 8;
    while i + 8 <= png.len() {
        let len = u32::from_be_bytes(png[i..i + 4].try_into().unwrap()) as usize;
        out.push(String::from_utf8_lossy(&png[i + 4..i + 8]).to_string());
        i += 12 + len;
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn encode(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
    let mut c = Cursor::new(Vec::new());
    img.write_to(&mut c, fmt).unwrap();
    c.into_inner()
}

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 2) as u16;
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A little-endian TIFF block (an EXIF payload) with one Orientation entry.
fn tiff_orientation(o: u16) -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend_from_slice(&8u32.to_le_bytes());
    t.extend_from_slice(&1u16.to_le_bytes());
    t.extend_from_slice(&0x0112u16.to_le_bytes());
    t.extend_from_slice(&3u16.to_le_bytes());
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&o.to_le_bytes());
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

/// `jpg` with an APP1 Exif segment (and optional extra segments) right after SOI.
fn jpeg_with(jpg: &[u8], segments: &[Vec<u8>]) -> Vec<u8> {
    let mut out = jpg[..2].to_vec();
    for s in segments {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&jpg[2..]);
    out
}

fn patch_png_ihdr(png: &[u8], w: u32, h: u32, depth: Option<u8>, color: Option<u8>) -> Vec<u8> {
    let mut p = png.to_vec();
    p[16..20].copy_from_slice(&w.to_be_bytes());
    p[20..24].copy_from_slice(&h.to_be_bytes());
    if let Some(d) = depth {
        p[24] = d;
    }
    if let Some(c) = color {
        p[25] = c;
    }
    let crc = crc32(&p[12..29]);
    p[29..33].copy_from_slice(&crc.to_be_bytes());
    p
}

fn decode_png(bytes: &[u8]) -> DynamicImage {
    assert_eq!(sniff_format(bytes), Some(ImageFormat::Png));
    image::load_from_memory_with_format(bytes, ImageFormat::Png).unwrap()
}

fn two_tone(w: u32, h: u32) -> DynamicImage {
    DynamicImage::ImageRgb8(RgbImage::from_fn(w, h, |x, _| if x < w / 2 { Rgb([230, 20, 20]) } else { Rgb([20, 20, 230]) }))
}

fn is_red(p: &Rgb<u8>) -> bool {
    p.0[0] > 150 && p.0[2] < 100
}
fn is_blue(p: &Rgb<u8>) -> bool {
    p.0[2] > 150 && p.0[0] < 100
}

// ─── Processing ───────────────────────────────────────────────────────────────

#[test]
fn png_jpeg_and_webp_become_square_pngs() {
    let img = two_tone(300, 200);
    for fmt in [ImageFormat::Png, ImageFormat::Jpeg, ImageFormat::WebP] {
        let p = process_image(&encode(&img, fmt)).unwrap_or_else(|e| panic!("{fmt:?}: {e:?}"));
        let large = decode_png(&p.large);
        let small = decode_png(&p.small);
        assert_eq!((large.width(), large.height()), (SIZE_LARGE, SIZE_LARGE), "{fmt:?}");
        assert_eq!((small.width(), small.height()), (SIZE_SMALL, SIZE_SMALL), "{fmt:?}");
        assert!(valid_version(&p.version));
        assert_eq!(p.version, content_version(&p.large));
        // Centre crop of 300×200: columns 50..250, so red on the left, blue on the right.
        let l = large.to_rgb8();
        assert!(is_red(l.get_pixel(8, 64)) && is_blue(l.get_pixel(120, 64)), "{fmt:?}");
    }
    // Tiny pictures are scaled up, tall ones cropped to their middle.
    let tall = DynamicImage::ImageRgb8(RgbImage::from_fn(10, 30, |_, y| if y < 10 { Rgb([0, 0, 0]) } else if y < 20 { Rgb([0, 220, 0]) } else { Rgb([0, 0, 0]) }));
    let p = process_image(&encode(&tall, ImageFormat::Png)).unwrap();
    let l = decode_png(&p.large).to_rgb8();
    assert!(l.get_pixel(64, 64).0[1] > 150 && l.get_pixel(5, 5).0[1] > 150, "the middle third fills the square");
}

#[test]
fn transparency_is_kept_and_opaque_pictures_drop_alpha() {
    let rgba = DynamicImage::ImageRgba8(RgbaImage::from_fn(64, 64, |x, _| if x < 32 { Rgba([255, 0, 0, 0]) } else { Rgba([0, 0, 255, 255]) }));
    let p = process_image(&encode(&rgba, ImageFormat::Png)).unwrap();
    assert_eq!(decode_png(&p.large).color(), image::ColorType::Rgba8);
    let opaque = two_tone(64, 64);
    let p = process_image(&encode(&opaque, ImageFormat::Png)).unwrap();
    assert_eq!(decode_png(&p.large).color(), image::ColorType::Rgb8);
}

#[test]
fn metadata_never_survives_processing() {
    let img = DynamicImage::ImageRgb8(RgbImage::from_pixel(64, 64, Rgb([10, 200, 10])));
    let png = encode(&img, ImageFormat::Png);
    let ihdr_end = 8 + 8 + 13 + 4;
    let mut tagged_png = png[..ihdr_end].to_vec();
    tagged_png.extend(png_chunk(b"tEXt", b"Comment\0SECRET-PNG-TEXT"));
    tagged_png.extend(png_chunk(b"eXIf", &[tiff_orientation(1), b"SECRET-PNG-EXIF".to_vec()].concat()));
    tagged_png.extend_from_slice(&png[ihdr_end..]);
    let jpg = encode(&img, ImageFormat::Jpeg);
    let tagged_jpg = jpeg_with(&jpg, &[
        jpeg_segment(0xE1, &[b"Exif\0\0".to_vec(), tiff_orientation(1), b"SECRET-JPEG-EXIF-GPS".to_vec()].concat()),
        jpeg_segment(0xFE, b"SECRET-JPEG-COMMENT"),
        jpeg_segment(0xE2, &[b"ICC_PROFILE\0\x01\x01".to_vec(), b"SECRET-ICC".to_vec()].concat()),
    ]);
    for input in [tagged_png, tagged_jpg] {
        assert!(contains(&input, b"SECRET"));
        let p = process_image(&input).unwrap();
        for out in [&p.large, &p.small] {
            assert!(!contains(out, b"SECRET"), "metadata leaked");
            let chunks = png_chunks(out);
            assert!(chunks.iter().all(|c| ["IHDR", "IDAT", "IEND"].contains(&c.as_str())), "{chunks:?}");
            assert!(!contains(out, &input[8..40]), "no original bytes are reused");
        }
    }
}

#[test]
fn exif_orientation_is_applied_before_cropping() {
    let jpg = encode(&two_tone(128, 64), ImageFormat::Jpeg);
    let with = |o: u16| jpeg_with(&jpg, &[jpeg_segment(0xE1, &[b"Exif\0\0".to_vec(), tiff_orientation(o)].concat())]);
    // 1 = as stored: red left, blue right.
    let l = decode_png(&process_image(&with(1)).unwrap().large).to_rgb8();
    assert!(is_red(l.get_pixel(8, 64)) && is_blue(l.get_pixel(120, 64)));
    // 6 = rotate 90° clockwise to display: the left (red) side ends up on top.
    let l = decode_png(&process_image(&with(6)).unwrap().large).to_rgb8();
    assert!(is_red(l.get_pixel(64, 8)) && is_blue(l.get_pixel(64, 120)));
}

#[test]
fn oversized_and_bomb_dimensions_are_refused_before_decoding() {
    let small = encode(&DynamicImage::ImageRgb8(RgbImage::new(8, 8)), ImageFormat::Png);
    for (w, h) in [(4097, 1), (1, 4097), (5000, 5000), (65_535, 65_535), (100_000, 100_000), (0x7fff_ffff, 1)] {
        let started = Instant::now();
        assert_eq!(process_image(&patch_png_ihdr(&small, w, h, None, None)).err(), Some(AvatarError::Dimensions), "{w}x{h}");
        assert!(started.elapsed() < Duration::from_secs(2), "{w}x{h} took {:?}", started.elapsed());
    }
    // 16-bit RGBA at 4096²: a 128 MiB output buffer, refused without allocating it.
    let rgba16 = patch_png_ihdr(&small, 4096, 4096, Some(16), Some(6));
    assert_eq!(process_image(&rgba16).err(), Some(AvatarError::Dimensions));
    // A JPEG whose frame header claims 65500 × 65500.
    let mut jpg = encode(&DynamicImage::ImageRgb8(RgbImage::new(8, 8)), ImageFormat::Jpeg);
    let sof = jpg.windows(2).position(|w| w == [0xFF, 0xC0]).expect("baseline SOF0");
    jpg[sof + 5..sof + 7].copy_from_slice(&65_500u16.to_be_bytes());
    jpg[sof + 7..sof + 9].copy_from_slice(&65_500u16.to_be_bytes());
    let started = Instant::now();
    let err = process_image(&jpg).err();
    assert!(matches!(err, Some(AvatarError::Dimensions | AvatarError::Malformed)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    // A legitimately large (but allowed) 4096 × 64 strip still works.
    assert!(process_image(&encode(&two_tone(4096, 64), ImageFormat::Png)).is_ok());
}

#[test]
fn malformed_and_unsupported_input_is_refused() {
    assert_eq!(process_image(b"").err(), Some(AvatarError::Empty));
    let mut huge = b"\x89PNG\r\n\x1a\n".to_vec();
    huge.resize(MAX_UPLOAD_BYTES + 1, 0);
    assert_eq!(process_image(&huge).err(), Some(AvatarError::TooLarge));
    for bad in [
        b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec(),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>".to_vec(),
        b"<!doctype html><img src=x onerror=alert(1)>".to_vec(),
        b"BM\x3e\x00\x00\x00".to_vec(),
        b"\x00\x00\x00\x0cjP  \r\n\x87\n".to_vec(),
    ] {
        assert_eq!(process_image(&bad).err(), Some(AvatarError::Unsupported));
    }
    let mut junk_png = b"\x89PNG\r\n\x1a\n".to_vec();
    junk_png.extend(std::iter::repeat(0xAB).take(1000));
    let mut junk_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    junk_jpg.extend(std::iter::repeat(0x5A).take(1000));
    let junk_webp = b"RIFF\x20\x00\x00\x00WEBPVP8 \x14\x00\x00\x00garbage-garbage-garb".to_vec();
    for bad in [junk_png, junk_jpg, junk_webp] {
        assert_eq!(process_image(&bad).err(), Some(AvatarError::Malformed));
    }
    let noisy = DynamicImage::ImageRgb8(RgbImage::from_fn(200, 200, |x, y| Rgb([(x * 7) as u8, (y * 13) as u8, (x ^ y) as u8])));
    for fmt in [ImageFormat::Png, ImageFormat::WebP] {
        let full = encode(&noisy, fmt);
        assert_eq!(process_image(&full[..full.len() / 2]).err(), Some(AvatarError::Malformed), "{fmt:?} truncated");
    }
}

#[tokio::test(start_paused = true)]
async fn processing_waits_for_the_single_slot_then_reports_busy() {
    let slots = Arc::new(Semaphore::new(PROCESS_SLOTS));
    let _held = slots.clone().acquire_owned().await.unwrap();
    let png = encode(&two_tone(16, 16), ImageFormat::Png);
    assert_eq!(process_in_background(&slots, png).await.err(), Some(AvatarError::Busy));
}

#[tokio::test]
async fn processing_runs_on_the_blocking_pool_and_frees_its_slot() {
    let slots = Arc::new(Semaphore::new(PROCESS_SLOTS));
    let png = encode(&two_tone(16, 16), ImageFormat::Png);
    assert!(process_in_background(&slots, png.clone()).await.is_ok());
    assert_eq!(process_in_background(&slots, b"GIF89a".to_vec()).await.err(), Some(AvatarError::Unsupported));
    assert_eq!(slots.available_permits(), PROCESS_SLOTS);
}

#[test]
fn small_helpers() {
    assert_eq!(canonical_host(" IRC.Example.NET. "), "irc.example.net");
    assert_eq!(canonical_host("[::1]"), "::1");
    assert_eq!(canonical_host("127.0.0.1"), "127.0.0.1");
    assert_eq!(image_file_version("avatar-0123456789abcdef-128.png"), Some("0123456789abcdef"));
    assert_eq!(image_file_version("avatar-0123456789abcdef-48.png"), Some("0123456789abcdef"));
    assert_eq!(image_file_version("avatar-0123456789abcdef-64.png"), None);
    assert_eq!(image_file_version("avatar-0123456789ABCDEF-128.png"), None);
    assert_eq!(image_file_version("appearance.json"), None);
    assert!(valid_token(&new_token()) && new_token() != new_token());
    let mut seen = SeenNicks::default();
    for i in 0..100 {
        seen.note(&format!("n{i}"));
    }
    assert_eq!(seen.fresh().count(), WHOIS_SEEN_MAX);
    seen.note("n0");
    assert!(seen.fresh().any(|n| n == "n0"));
    seen.note(&"x".repeat(NICK_MAX_BYTES + 1));
    assert!(!seen.fresh().any(|n| n.len() > NICK_MAX_BYTES));
    seen.clear();
    assert_eq!(seen.fresh().count(), 0);
}

// ─── Fixture ──────────────────────────────────────────────────────────────────

struct Fixture {
    dir: PathBuf,
    auth: Arc<AuthManager>,
    store: Arc<AvatarStore>,
    connections: Arc<DashMap<String, Arc<Mutex<IrcConnection>>>>,
    conn_owners: Arc<DashMap<String, String>>,
    remote: Arc<remote::RemoteAvatars>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("cryptirc-avatar-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("users")).unwrap();
    // Minimal records are enough for sessions; the admin needs a full one (is_admin parses it).
    for u in ["alice", "bob", "carol", "mallory"] {
        std::fs::write(dir.join(format!("users/{u}.json")), format!(r#"{{"username":"{u}"}}"#)).unwrap();
    }
    std::fs::write(
        dir.join("users/root.json"),
        r#"{"username":"root","email":"","password_hash":"x","verified":true,"created_at":0,"admin":true}"#,
    )
    .unwrap();
    let auth = Arc::new(AuthManager::new(dir.to_str().unwrap()).unwrap());
    let store = Arc::new(AvatarStore::new(dir.to_str().unwrap(), true));
    std::fs::create_dir_all(dir.join("avatar_remote")).unwrap();
    let remote = Arc::new(remote::RemoteAvatars::with(
        dir.join("avatar_remote"),
        Arc::new(Semaphore::new(8)),
        Arc::new(DashMap::new()),
        "https://cryptirc.example/chat",
        true,
        Duration::from_secs(2),
    ));
    Fixture { dir, auth, store, connections: Arc::new(DashMap::new()), conn_owners: Arc::new(DashMap::new()), remote }
}

impl Fixture {
    fn route_state(&self) -> AvatarRouteState {
        AvatarRouteState {
            auth: self.auth.clone(),
            store: self.store.clone(),
            connections: self.connections.clone(),
            conn_owners: self.conn_owners.clone(),
            remote: self.remote.clone(),
            link: || 1,
        }
    }
    async fn give_avatar(&self, user: &str, color: [u8; 3]) -> AvatarMeta {
        let png = encode(&DynamicImage::ImageRgb8(RgbImage::from_pixel(32, 32, Rgb(color))), ImageFormat::Png);
        self.store.save(&self.auth, user, self.auth.account_epoch(user), process_image(&png).unwrap(), true).await.unwrap()
    }
    /// A live connection of `owner` dialing `server:port` as `nick`, in `channels`.
    fn add_conn(&self, owner: &str, nick: &str, server: &str, port: u16, channels: &[(&str, &[&str])]) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut c = IrcConnection::for_test(&id, nick, server, port);
        for (name, names) in channels {
            let key = c.casemapping.fold(name);
            c.channels.insert(key, crate::irc::ChannelState {
                name: name.to_string(),
                topic: String::new(),
                names: names.iter().map(|s| s.to_string()).collect(),
                key: None,
            });
        }
        self.conn_owners.insert(id.clone(), owner.to_string());
        self.connections.insert(id.clone(), Arc::new(Mutex::new(c)));
        id
    }
    async fn edit(&self, id: &str, f: impl FnOnce(&mut IrcConnection)) {
        let conn = self.connections.get(id).unwrap().clone();
        let mut c = conn.lock().await;
        f(&mut c);
    }
    async fn lookup(&self, viewer: &str, conn: &str, nicks: &[&str]) -> Result<HashMap<String, AvatarMeta>, LookupError> {
        let nicks: Vec<String> = nicks.iter().map(|s| s.to_string()).collect();
        discover(&self.connections, &self.conn_owners, &self.store, &self.auth, 1, viewer, conn, &nicks).await
    }
}

fn files_of(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

// ─── Storage ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn store_saves_replaces_reloads_and_removes() {
    let f = fixture();
    let first = f.give_avatar("alice", [200, 0, 0]).await;
    assert!(first.visible && valid_token(&first.token));
    assert_eq!(f.store.owner_of(&first.token).as_deref(), Some("alice"));
    let dir = f.dir.join("users/alice");
    assert_eq!(files_of(&dir), vec![format!("avatar-{}-128.png", first.v), format!("avatar-{}-48.png", first.v), "avatar.json".to_string()]);
    // Replace: new token (P2-FILE-AV4: the old one no longer names the owner), new version,
    // old pictures gone, the visibility choice kept.
    f.store.set_visible("alice", false).await.unwrap();
    let second = f.give_avatar("alice", [0, 200, 0]).await;
    assert!(valid_token(&second.token));
    assert_ne!(second.token, first.token);
    assert!(f.store.owner_of(&first.token).is_none(), "the previous picture's token is forgotten");
    assert_eq!(f.store.owner_of(&second.token).as_deref(), Some("alice"));
    assert_ne!(second.v, first.v);
    assert!(!second.visible);
    assert_eq!(files_of(&dir), vec![format!("avatar-{}-128.png", second.v), format!("avatar-{}-48.png", second.v), "avatar.json".to_string()]);
    assert!(f.store.read_image("alice", &second.v, SIZE_SMALL).await.is_some());
    assert!(f.store.read_image("alice", &first.v, SIZE_LARGE).await.is_none());
    // A restart indexes it again; junk and unsafe directories are ignored.
    std::fs::create_dir_all(f.dir.join("users/bob")).unwrap();
    std::fs::write(f.dir.join("users/bob/avatar.json"), r#"{"token":"../../etc","v":"x"}"#).unwrap();
    std::fs::create_dir_all(f.dir.join("users/Not-Lower")).unwrap();
    std::fs::write(f.dir.join("users/Not-Lower/avatar.json"), serde_json::to_vec(&second).unwrap()).unwrap();
    let reloaded = AvatarStore::load(f.dir.to_str().unwrap(), true).await;
    assert_eq!(reloaded.meta("alice"), Some(second.clone()));
    assert_eq!(reloaded.owner_of(&second.token).as_deref(), Some("alice"));
    assert!(reloaded.meta("bob").is_none() && reloaded.meta("not-lower").is_none() && reloaded.meta("Not-Lower").is_none());
    // Remove: index and files.
    assert!(f.store.remove("alice").await);
    assert!(f.store.meta("alice").is_none() && f.store.owner_of(&second.token).is_none());
    assert!(files_of(&dir).is_empty());
    assert!(!f.store.remove("alice").await);
    // A new upload gets a new token.
    let third = f.give_avatar("alice", [0, 0, 200]).await;
    assert_ne!(third.token, first.token);
}

#[tokio::test]
async fn deleted_or_deleting_accounts_cannot_store_and_purge_forgets() {
    let f = fixture();
    let png = encode(&two_tone(16, 16), ImageFormat::Png);
    std::fs::remove_file(f.dir.join("users/mallory.json")).unwrap();
    assert_eq!(f.store.save(&f.auth, "mallory", 0, process_image(&png).unwrap(), true).await.err(), Some(AvatarError::Gone));
    assert_eq!(f.store.save(&f.auth, "../x", 0, process_image(&png).unwrap(), true).await.err(), Some(AvatarError::Gone));
    let meta = f.give_avatar("carol", [1, 2, 3]).await;
    let epoch = f.auth.account_epoch("carol");
    f.auth.begin_account_deletion("carol").await;
    assert_eq!(f.store.save(&f.auth, "carol", epoch, process_image(&png).unwrap(), true).await.err(), Some(AvatarError::Gone));
    f.store.purge_user("carol").await;
    assert!(f.store.owner_of(&meta.token).is_none());
    assert!(files_of(&f.dir.join("users/carol")).is_empty());
    f.auth.end_account_deletion("carol");
    // Audit H (avatar.rs:787): an upload accepted for the deleted account, completed after
    // the same name was registered again, must not land on the new account.
    assert_eq!(f.store.save(&f.auth, "carol", epoch, process_image(&png).unwrap(), true).await.err(), Some(AvatarError::Gone));
    assert!(f.store.meta("carol").is_none() && files_of(&f.dir.join("users/carol")).is_empty());
    assert!(f.store.save(&f.auth, "carol", f.auth.account_epoch("carol"), process_image(&png).unwrap(), true).await.is_ok(), "the new account's own upload works");
    // An account re-created behind the server's back does not inherit the old token.
    let alice = f.give_avatar("alice", [9, 9, 9]).await;
    std::fs::remove_dir_all(f.dir.join("users/alice")).unwrap();
    let again = f.give_avatar("alice", [8, 8, 8]).await;
    assert_ne!(again.token, alice.token);
    assert!(f.store.owner_of(&alice.token).is_none());
}

// ─── Routes ───────────────────────────────────────────────────────────────────

/// reqwest is built without its `json` feature here.
trait JsonValue {
    async fn json_value(self) -> serde_json::Value;
}
impl JsonValue for reqwest::Response {
    async fn json_value(self) -> serde_json::Value {
        serde_json::from_slice(&self.bytes().await.unwrap()).unwrap()
    }
}

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn router(state: AvatarRouteState, base: &str) -> axum::Router {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{delete, get, post};
    let inner = axum::Router::new()
        .route(
            "/api/avatar/me",
            get(route_me_get).post(route_me_upload).put(route_me_settings).delete(route_me_delete)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        .route("/api/avatar/lookup", post(route_lookup).layer(DefaultBodyLimit::max(LOOKUP_BODY_MAX)))
        .route("/avatar/:token", get(route_image))
        .route("/avatar/pub/:file", get(route_public_image))
        .route("/avatar/remote/:rid", get(remote::route_remote_image))
        .route("/admin/user/:username/avatar", delete(route_admin_remove));
    let app = if base.is_empty() { inner } else { axum::Router::new().nest(base, inner) };
    app.layer(axum::middleware::from_fn(crate::security_headers_mw)).with_state(state)
}

#[tokio::test]
async fn routes_authorize_every_request_at_every_base_path() {
    for base in ["", "/cryptirc", "/nested/prefix"] {
        let f = fixture();
        let alice = f.auth.issue_session("alice");
        let bob = f.auth.issue_session("bob");
        let carol = f.auth.issue_session("carol");
        let root = f.auth.issue_session("root");
        let meta = f.give_avatar("alice", [200, 50, 50]).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = router(f.route_state(), base);
        let _server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = |p: &str| format!("http://{address}{base}{p}");
        let img = url(&format!("/avatar/{}?v={}", meta.token, meta.v));

        // ── the picture ──
        let r = client.get(&img).send().await.unwrap();
        assert_eq!(r.status(), 401, "{base}: no session");
        assert_eq!(r.headers()["cache-control"], "private, no-store");
        assert_eq!(client.get(&img).bearer_auth(uuid::Uuid::new_v4().to_string()).send().await.unwrap().status(), 401);
        assert_eq!(client.get(&img).header("cookie", "cryptirc_token=not-a-session").send().await.unwrap().status(), 401);
        // Audit M (browser caching): the picture takes the Authorization header only (the
        // app fetches it into memory) — a cookie alone, as a cached <img> would send, is 401.
        assert_eq!(client.get(&img).header("cookie", format!("cryptirc_token={bob}")).send().await.unwrap().status(), 401);
        let r = client.get(&img).bearer_auth(&bob).send().await.unwrap();
        assert_eq!(r.status(), 200, "{base}: another account of this instance");
        assert_eq!(r.headers()["content-type"], "image/png");
        assert_eq!(r.headers()["cache-control"], "private, no-store", "never reused without coming back here");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(r.headers()["cross-origin-resource-policy"], "same-origin");
        assert!(r.headers().get("set-cookie").is_none());
        let etag = r.headers()["etag"].to_str().unwrap().to_string();
        let body = r.bytes().await.unwrap();
        assert_eq!(decode_png(&body).width(), SIZE_LARGE);
        let r = client.get(&img).bearer_auth(&bob).header("if-none-match", &etag).send().await.unwrap();
        assert_eq!(r.status(), 304, "revalidation");
        assert_eq!(client.get(&img).header("if-none-match", &etag).send().await.unwrap().status(), 401, "revalidation still needs a session");
        let r = client.get(format!("{img}&s=48")).bearer_auth(&carol).send().await.unwrap();
        assert_eq!(decode_png(&r.bytes().await.unwrap()).width(), SIZE_SMALL);
        for bad in [
            format!("/avatar/{}?v={}&s=64", meta.token, meta.v),
            format!("/avatar/{}?v=0000000000000000", meta.token),
            format!("/avatar/{}", meta.token),
            format!("/avatar/{}?v={}", "0".repeat(32), meta.v),
            format!("/avatar/alice?v={}", meta.v),
            format!("/avatar/{}?v={}", meta.token.to_uppercase(), meta.v),
        ] {
            let r = client.get(url(&bad)).bearer_auth(&bob).send().await.unwrap();
            assert_eq!(r.status(), 404, "{base}{bad}");
            assert_eq!(r.headers()["cache-control"], "private, no-store");
        }
        // Opted out: the owner and admins still see it, nobody else does.
        f.store.set_visible("alice", false).await.unwrap();
        assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 404);
        assert_eq!(client.get(&img).bearer_auth(&alice).send().await.unwrap().status(), 200);
        assert_eq!(client.get(&img).bearer_auth(&root).send().await.unwrap().status(), 200);
        f.store.set_visible("alice", true).await.unwrap();
        // Admin switch off: nothing is served.
        f.store.set_enabled(false);
        assert_eq!(client.get(&img).bearer_auth(&alice).send().await.unwrap().status(), 404);
        f.store.set_enabled(true);
        // Audit M (avatar.rs:870): the owner's account status is checked on every serve.
        let record = f.dir.join("users/alice.json");
        let saved = std::fs::read(&record).unwrap();
        std::fs::write(&record, r#"{"username":"alice","email":"","password_hash":"x","verified":false,"created_at":0,"disabled":true}"#).unwrap();
        assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 404, "disabled owner");
        assert_eq!(client.get(&img).bearer_auth(&root).send().await.unwrap().status(), 200, "admins can still moderate it");
        std::fs::write(&record, &saved).unwrap();
        std::fs::remove_file(&record).unwrap();
        assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 404, "owner record gone");
        std::fs::write(&record, &saved).unwrap();
        assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 200);

        // ── own avatar ──
        let me = url("/api/avatar/me");
        assert_eq!(client.get(&me).send().await.unwrap().status(), 401);
        assert_eq!(client.get(&me).header("cookie", format!("cryptirc_token={bob}")).send().await.unwrap().status(), 401, "API routes take no cookie");
        let r: serde_json::Value = client.get(&me).bearer_auth(&bob).send().await.unwrap().json_value().await;
        assert_eq!(r["enabled"], true);
        assert!(r["avatar"].is_null());
        let png = encode(&two_tone(64, 48), ImageFormat::Png);
        assert_eq!(client.post(&me).body(png.clone()).send().await.unwrap().status(), 401);
        let r = client.post(&me).bearer_auth(&bob).header("content-type", "image/png").body(png.clone()).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["cache-control"], "private, no-store");
        let r: serde_json::Value = r.json_value().await;
        let bob_token = r["avatar"]["t"].as_str().unwrap().to_string();
        let bob_v = r["avatar"]["v"].as_str().unwrap().to_string();
        assert_eq!(r["visible"], true);
        assert!(f.dir.join(format!("users/bob/avatar-{bob_v}-128.png")).exists());
        let r = client.get(url(&format!("/avatar/{bob_token}?v={bob_v}"))).bearer_auth(&alice).send().await.unwrap();
        assert_eq!(r.status(), 200);
        // Audit M (avatar.rs:779): one body in flight per account, a few process-wide.
        f.store.uploading.insert("bob".into(), ());
        assert_eq!(client.post(&me).bearer_auth(&bob).body(png.clone()).send().await.unwrap().status(), 429);
        f.store.uploading.remove("bob");
        let permits = f.store.upload_bodies.clone().try_acquire_many_owned(UPLOAD_BODIES_MAX as u32).unwrap();
        assert_eq!(client.post(&me).bearer_auth(&bob).body(png.clone()).send().await.unwrap().status(), 503);
        drop(permits);
        assert!(f.store.uploading.is_empty(), "a refused request leaves no slot behind");
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();
        assert_eq!(client.post(&me).bearer_auth(&bob).body(gif).send().await.unwrap().status(), 415);
        let mut junk = b"\x89PNG\r\n\x1a\n".to_vec();
        junk.extend(std::iter::repeat(1u8).take(100));
        assert_eq!(client.post(&me).bearer_auth(&bob).body(junk).send().await.unwrap().status(), 400);
        // Over 2 MB: 413 before the body is read (the server may close the connection while
        // the client is still sending, which also counts as refused).
        let mut big = png.clone();
        big.resize(MAX_UPLOAD_BYTES + 1, 0);
        if let Ok(r) = client.post(&me).bearer_auth(&bob).body(big).send().await {
            assert_eq!(r.status(), 413);
        }
        assert!(f.store.meta("bob").map_or(true, |m| m.v == bob_v), "nothing was stored");
        let r: serde_json::Value = client.put(&me).bearer_auth(&bob).header("content-type", "application/json").body((serde_json::json!({"visible": false})).to_string()).send().await.unwrap().json_value().await;
        assert_eq!(r["visible"], false);
        assert_eq!(client.get(url(&format!("/avatar/{bob_token}?v={bob_v}"))).bearer_auth(&alice).send().await.unwrap().status(), 404);
        assert_eq!(client.put(&me).bearer_auth(&carol).header("content-type", "application/json").body((serde_json::json!({"visible": false})).to_string()).send().await.unwrap().status(), 404);
        assert_eq!(client.delete(&me).send().await.unwrap().status(), 401);
        let r: serde_json::Value = client.delete(&me).bearer_auth(&bob).send().await.unwrap().json_value().await;
        assert!(r["avatar"].is_null());
        assert!(files_of(&f.dir.join("users/bob")).is_empty());
        assert_eq!(client.get(url(&format!("/avatar/{bob_token}?v={bob_v}"))).bearer_auth(&bob).send().await.unwrap().status(), 404);
        f.store.set_enabled(false);
        let r = client.post(&me).bearer_auth(&bob).body(png.clone()).send().await.unwrap();
        assert_eq!(r.status(), 403, "uploads refused while avatars are off");
        let r: serde_json::Value = client.get(&me).bearer_auth(&bob).send().await.unwrap().json_value().await;
        assert_eq!(r["enabled"], false);
        f.store.set_enabled(true);

        // ── lookups ──
        let lookup = url("/api/avatar/lookup");
        let alice_conn = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", &["alice"])]);
        let body = serde_json::json!({"conn_id": alice_conn, "nicks": ["alice"]});
        assert_eq!(client.post(&lookup).header("content-type", "application/json").body((body).to_string()).send().await.unwrap().status(), 401);
        let r = client.post(&lookup).bearer_auth(&bob).header("content-type", "application/json").body((body).to_string()).send().await.unwrap();
        assert_eq!(r.status(), 404, "someone else's connection");
        let r = client.post(&lookup).bearer_auth(&alice).header("content-type", "application/json").body((body).to_string()).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["cache-control"], "private, no-store");
        let r: serde_json::Value = r.json_value().await;
        assert_eq!(r["avatars"]["alice"]["t"], meta.token.as_str());
        assert_eq!(r["ttl"], LOOKUP_TTL_SECS);
        let many: Vec<String> = (0..=LOOKUP_MAX_NICKS).map(|i| format!("n{i}")).collect();
        let r = client.post(&lookup).bearer_auth(&alice).header("content-type", "application/json").body((serde_json::json!({"conn_id": alice_conn, "nicks": many})).to_string()).send().await.unwrap();
        assert_eq!(r.status(), 400);

        // ── admin remove ──
        let admin = url("/admin/user/alice/avatar");
        assert_eq!(client.delete(&admin).send().await.unwrap().status(), 401);
        assert_eq!(client.delete(&admin).bearer_auth(&bob).send().await.unwrap().status(), 403);
        assert_eq!(client.delete(url("/admin/user/..%2F..%2Fetc/avatar")).bearer_auth(&root).send().await.unwrap().status(), 400);
        assert_eq!(client.delete(&admin).bearer_auth(&root).send().await.unwrap().status(), 200);
        assert_eq!(client.delete(&admin).bearer_auth(&root).send().await.unwrap().status(), 404);
        assert_eq!(client.get(&img).bearer_auth(&alice).send().await.unwrap().status(), 404);
    }
}

#[tokio::test]
async fn lookups_are_rate_limited_per_account() {
    let f = fixture();
    for _ in 0..LOOKUP_RATE_MAX {
        assert!(f.store.lookup_rate_ok("alice"));
    }
    assert!(!f.store.lookup_rate_ok("alice"));
    assert!(f.store.lookup_rate_ok("bob"), "per account");
}

// ─── Discovery ────────────────────────────────────────────────────────────────

const ROOM: &[&str] = &["@alice", "+bob", "mallory", "Carol"];

#[tokio::test]
async fn same_server_host_matches_regardless_of_port_and_spelling() {
    let f = fixture();
    let bob = f.give_avatar("bob", [0, 0, 255]).await;
    let alice_av = f.give_avatar("alice", [255, 0, 0]).await;
    let viewer = f.add_conn("alice", "alice", "irc.example.net", 6697, &[("#room", ROOM)]);
    f.add_conn("bob", "bob", " IRC.Example.NET. ", 6667, &[("#room", ROOM)]);
    let found = f.lookup("alice", &viewer, &["bob", "+bob", "BOB", "mallory", "alice", "nobody"]).await.unwrap();
    assert_eq!(found.get("bob"), Some(&bob));
    assert_eq!(found.get("BOB"), Some(&bob), "answers use the spelling asked");
    assert_eq!(found.get("alice"), Some(&alice_av), "the viewer sees their own avatar");
    assert!(!found.contains_key("mallory") && !found.contains_key("nobody"), "no avatar / not a CryptIRC user");
    assert_eq!(found.len(), 3);
}

#[tokio::test]
async fn a_different_host_or_a_fake_network_name_never_matches() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "127.0.0.1", 6667, &[("#room", ROOM)]);
    crate::e2e::note_isupport(&viewer, &["NETWORK=TwistedNET".to_string()]);
    // The very same ircd under another name is another host for this rule.
    let alias = f.add_conn("bob", "bob", "localhost", 6667, &[("#room", ROOM)]);
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    // A look-alike ircd advertising the same NETWORK name, where "bob" was taken.
    f.connections.remove(&alias);
    let fake = f.add_conn("bob", "bob", "irc.evil.example", 6667, &[("#room", ROOM)]);
    crate::e2e::note_isupport(&fake, &["NETWORK=TwistedNET".to_string()]);
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    // Same host, but the two connections report different NETWORK names (a bouncer host
    // fronting two networks): vetoed.
    f.connections.remove(&fake);
    let bnc = f.add_conn("bob", "bob", "127.0.0.1", 6697, &[("#room", ROOM)]);
    crate::e2e::note_isupport(&bnc, &["NETWORK=OtherNet".to_string()]);
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    // Same host and the same name (or no name yet): a match.
    crate::e2e::note_isupport(&bnc, &["NETWORK=TwistedNET".to_string()]);
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
}

#[tokio::test]
async fn only_nicks_the_viewer_sees_are_answered() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", &["alice", "mallory"])]);
    f.add_conn("bob", "Bob", "irc.test", 6667, &[("#secret", &["Bob"])]);
    assert!(f.lookup("alice", &viewer, &["Bob"]).await.unwrap().is_empty(), "no shared channel");
    f.edit(&viewer, |c| c.whois_seen.note("bob")).await;
    assert_eq!(f.lookup("alice", &viewer, &["Bob"]).await.unwrap().len(), 1, "a WHOIS reply showed the nick");
    f.edit(&viewer, |c| c.whois_seen.clear()).await;
    assert!(f.lookup("alice", &viewer, &["Bob"]).await.unwrap().is_empty());
}

#[tokio::test]
async fn opted_out_disconnected_deleted_or_avatarless_owners_are_never_revealed() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    let bob_conn = f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
    // Opted out: hidden from others, still shown to the owner.
    f.store.set_visible("bob", false).await.unwrap();
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    assert_eq!(f.lookup("bob", &bob_conn, &["bob"]).await.unwrap().len(), 1);
    f.store.set_visible("bob", true).await.unwrap();
    // Not live.
    f.edit(&bob_conn, |c| c.connected = false).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&bob_conn, |c| c.connected = true).await;
    f.edit(&bob_conn, |c| c.registered = false).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&bob_conn, |c| c.registered = true).await;
    // The viewer's own connection is down: no answers from stale member lists.
    f.edit(&viewer, |c| c.registered = false).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&viewer, |c| c.registered = true).await;
    // Being deleted, or the record is gone.
    f.auth.begin_account_deletion("bob").await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.auth.end_account_deletion("bob");
    let record = f.dir.join("users/bob.json");
    let saved = std::fs::read(&record).unwrap();
    std::fs::remove_file(&record).unwrap();
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    std::fs::write(&record, &saved).unwrap();
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
    // Disabled (banned) by an admin while the IRC session stays up.
    std::fs::write(&record, r#"{"username":"bob","email":"","password_hash":"x","verified":false,"created_at":0,"disabled":true}"#).unwrap();
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    std::fs::write(&record, &saved).unwrap();
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
    // Avatars switched off by the admin.
    f.store.set_enabled(false);
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.store.set_enabled(true);
    // No avatar.
    f.store.remove("bob").await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_current_nick_counts_and_ambiguity_fails_closed() {
    let f = fixture();
    let bob = f.give_avatar("bob", [0, 0, 255]).await;
    f.give_avatar("carol", [0, 255, 0]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", &["alice", "bob", "bobby"])]);
    let bob_conn = f.add_conn("bob", "bobby", "irc.test", 6667, &[]);
    // The server tracks bob's connection as "bobby"; "bob" in the list is someone else.
    let found = f.lookup("alice", &viewer, &["bob", "bobby"]).await.unwrap();
    assert!(!found.contains_key("bob"));
    assert_eq!(found.get("bobby"), Some(&bob));
    // Two accounts' live connections hold the same nick (two ircds / a bouncer on one
    // host): neither is vouched for.
    f.add_conn("carol", "BOBBY", "irc.test", 7000, &[]);
    assert!(f.lookup("alice", &viewer, &["bobby"]).await.unwrap().is_empty());
    let _ = bob_conn;
}

#[tokio::test]
async fn nicks_compare_under_the_networks_casemapping_never_wider() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", &["alice", "a{b"])]);
    f.add_conn("bob", "a[b", "irc.test", 6667, &[]);
    // Unknown casemapping → ASCII only: a[b and a{b are different nicks.
    assert!(f.lookup("alice", &viewer, &["a{b"]).await.unwrap().is_empty());
    f.edit(&viewer, |c| c.server_casemapping = Some(cryptirc::ircproto::CaseMapping::Ascii)).await;
    assert!(f.lookup("alice", &viewer, &["a{b"]).await.unwrap().is_empty());
    // rfc1459 says they are the same nick.
    f.edit(&viewer, |c| c.server_casemapping = Some(cryptirc::ircproto::CaseMapping::Rfc1459)).await;
    assert_eq!(f.lookup("alice", &viewer, &["a{b"]).await.unwrap().len(), 1);
}

#[tokio::test]
async fn only_the_owner_of_a_connection_may_ask_through_it() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    let bob_conn = f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    assert_eq!(f.lookup("mallory", &viewer, &["bob"]).await.err(), Some(LookupError::NotYourConnection));
    assert_eq!(f.lookup("alice", &bob_conn, &["bob"]).await.err(), Some(LookupError::NotYourConnection));
    assert_eq!(f.lookup("alice", &uuid::Uuid::new_v4().to_string(), &["bob"]).await.err(), Some(LookupError::NotYourConnection));
    assert_eq!(f.lookup("alice", &viewer.to_uppercase(), &["bob"]).await.err(), Some(LookupError::NotYourConnection));
    // Junk nicks are ignored, not errors.
    let found = f.lookup("alice", &viewer, &["", "a b", "x\r\ny", &"n".repeat(100), "bob"]).await.unwrap();
    assert_eq!(found.len(), 1);
}


// ─── Audit round 1 (Codex) ────────────────────────────────────────────────────

fn stream_body<S>(stream: S) -> Body
where
    S: futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send + 'static,
{
    Body::from_stream(stream)
}

#[tokio::test(start_paused = true)]
async fn upload_bodies_are_bounded_in_size_and_time() {
    use futures_util::{stream, StreamExt};
    // Stalls after the first chunk: refused at the idle limit, not held forever.
    let stalled = stream::once(async { Ok(axum::body::Bytes::from_static(b"\x89PNG")) }).chain(stream::pending());
    assert_eq!(read_upload(stream_body(stalled)).await.err(), Some(AvatarError::Slow));
    // A trickle that never ends: refused at the total deadline.
    let trickle = stream::unfold((), |_| async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        Some((Ok(axum::body::Bytes::from_static(b"x")), ()))
    });
    let started = tokio::time::Instant::now();
    assert_eq!(read_upload(stream_body(trickle)).await.err(), Some(AvatarError::Slow));
    assert!(started.elapsed() <= UPLOAD_TOTAL + UPLOAD_IDLE);
    // Over the cap: refused as soon as it is exceeded.
    let big = stream::iter((0..40).map(|_| Ok(axum::body::Bytes::from(vec![0u8; 64 * 1024]))));
    assert_eq!(read_upload(stream_body(big)).await.err(), Some(AvatarError::TooLarge));
    let ok = stream::iter(vec![Ok(axum::body::Bytes::from_static(b"ab")), Ok(axum::body::Bytes::from_static(b"cd"))]);
    assert_eq!(read_upload(stream_body(ok)).await.unwrap(), b"abcd");
}

/// P2-FILE-AV3: a body that never idles but trickles is cut off soon after the grace period
/// (it used to hold one of the four body slots for the whole minute); a slow but steady
/// upload still completes.
#[tokio::test(start_paused = true)]
async fn trickling_upload_bodies_are_cut_off_after_the_grace_period() {
    use futures_util::{stream, StreamExt};
    let trickle = stream::unfold((), |_| async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        Some((Ok(axum::body::Bytes::from_static(b"x")), ()))
    });
    let started = tokio::time::Instant::now();
    assert_eq!(read_upload(stream_body(trickle)).await.err(), Some(AvatarError::Slow));
    assert!(started.elapsed() <= UPLOAD_GRACE + Duration::from_secs(3), "{:?}", started.elapsed());
    // 8 KiB/s for 40 s (a slow mobile link): accepted.
    let steady = stream::iter(0..40).then(|_| async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok(axum::body::Bytes::from(vec![0u8; 8 * 1024]))
    });
    assert_eq!(read_upload(stream_body(steady)).await.unwrap().len(), 40 * 8 * 1024);
    // A small picture that arrives slowly but within the grace period: accepted.
    let small = stream::iter(0..8).then(|_| async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok(axum::body::Bytes::from(vec![0u8; 512]))
    });
    assert_eq!(read_upload(stream_body(small)).await.unwrap().len(), 8 * 512);
}

/// P2-FILE-AV3: one avatar body at a time per client address (several accounts on one
/// address used to be able to hold every body slot); the slots are released afterwards.
#[tokio::test]
async fn one_avatar_upload_body_per_client_address() {
    let f = fixture();
    let bob = f.auth.issue_session("bob");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(f.route_state(), "");
    let _server = Server(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let me = format!("http://{address}/api/avatar/me");
    let png = encode(&two_tone(64, 48), ImageFormat::Png);
    f.store.uploading_from.insert("198.51.100.20".into(), ());
    let r = client.post(&me).bearer_auth(&bob).header(crate::CLIENT_KEY_HEADER, "198.51.100.20").body(png.clone()).send().await.unwrap();
    assert_eq!(r.status(), 429, "that address is already sending a body");
    assert!(f.store.uploading.is_empty(), "the account's slot was released");
    let r = client.post(&me).bearer_auth(&bob).header(crate::CLIENT_KEY_HEADER, "198.51.100.21").body(png.clone()).send().await.unwrap();
    assert_eq!(r.status(), 200, "another address is served");
    assert_eq!(f.store.uploading_from.len(), 1, "the finished upload released its address");
    f.store.uploading_from.remove("198.51.100.20");
    let permits = f.store.upload_bodies.clone().try_acquire_many_owned(UPLOAD_BODIES_MAX as u32).unwrap();
    let r = client.post(&me).bearer_auth(&bob).header(crate::CLIENT_KEY_HEADER, "198.51.100.21").body(png.clone()).send().await.unwrap();
    assert_eq!(r.status(), 503);
    drop(permits);
    assert!(f.store.uploading.is_empty() && f.store.uploading_from.is_empty(), "a refused request leaves no slot behind");
}

#[test]
fn bouncer_capabilities_and_isupport_are_recognised() {
    assert!(caps_name_a_bouncer("multi-prefix znc.in/batch server-time"));
    assert!(caps_name_a_bouncer("ZNC.IN/server-time-iso"));
    assert!(caps_name_a_bouncer("soju.im/bouncer-networks-notify sasl=PLAIN"));
    assert!(caps_name_a_bouncer("draft/bouncer-networks=notify"));
    assert!(caps_name_a_bouncer("causal.agency/passive"));
    assert!(!caps_name_a_bouncer("multi-prefix sasl=PLAIN,EXTERNAL draft/chathistory message-tags"));
    // Ergo, a real ircd, advertises these two (seen live on the test ircd).
    assert!(!caps_name_a_bouncer("draft/read-marker echo-message ergo.chat/nope userhost-in-names znc.in/playback znc.in/self-message"));
    assert!(cap_line_names_a_bouncer(Some("irc.znc.in"), "multi-prefix"));
    assert!(!cap_line_names_a_bouncer(Some("ergo.test"), "multi-prefix znc.in/self-message"));
    assert!(isupport_names_a_bouncer(&["me".into(), "BOUNCER_NETID=42".into(), "are supported".into()]));
    assert!(!isupport_names_a_bouncer(&["me".into(), "NETWORK=Libera.Chat".into()]));
}

#[tokio::test]
async fn connections_behind_a_bouncer_or_not_yet_negotiated_are_never_matched() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "bnc.example", 6697, &[("#room", ROOM)]);
    let bob_conn = f.add_conn("bob", "bob", "bnc.example", 6697, &[("#room", ROOM)]);
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1, "both negotiated with a plain ircd");
    // Audit H (avatar.rs:658): a shared bouncer authenticates itself, not each upstream.
    f.edit(&bob_conn, |c| note_cap_line(c, Some("irc.znc.in"), "LS", false, "multi-prefix", false)).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty(), "the holder is behind a bouncer");
    f.edit(&bob_conn, |c| c.behind_bouncer = false).await;
    f.edit(&viewer, |c| note_cap_line(c, Some("bnc.example"), "NEW", false, "soju.im/bouncer-networks", false)).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty(), "the viewer is behind a bouncer");
    f.edit(&viewer, |c| c.behind_bouncer = false).await;
    // Unknown (CAP negotiation not seen in this process): no match either way.
    f.edit(&bob_conn, |c| c.cap_ls_done = false).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&bob_conn, |c| c.cap_ls_done = true).await;
    f.edit(&viewer, |c| c.cap_ls_done = false).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&viewer, |c| c.cap_ls_done = true).await;
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
}

#[tokio::test]
async fn one_accounts_bouncer_connection_never_affects_another_connection() {
    // Self-review (security review of the first fix): classification is per live connection.
    // A shared, persisted per-host registry could be grown or steered by any account; here an
    // account behind a bouncer on another port of the same host only loses its own matches.
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    f.give_avatar("mallory", [9, 9, 9]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", &["alice", "bob", "mal"])]);
    f.add_conn("bob", "bob", "irc.test", 6667, &[]);
    let mal = f.add_conn("mallory", "mal", "irc.test", 7000, &[]);
    f.edit(&mal, |c| note_cap_line(c, None, "LS", false, "znc.in/batch multi-prefix", false)).await;
    let found = f.lookup("alice", &viewer, &["bob", "mal"]).await.unwrap();
    assert!(found.contains_key("bob"), "other connections on the host keep matching");
    assert!(!found.contains_key("mal"), "the bouncer connection itself is never matched");
}

#[test]
fn cap_lines_classify_their_own_connection() {
    let mut c = IrcConnection::for_test("c1", "me", "irc.test", 6667);
    c.cap_ls_done = false;
    note_cap_line(&mut c, Some("irc.test"), "LS", true, "multi-prefix znc.in/self-message znc.in/playback", false);
    assert!(!c.cap_ls_done && !c.behind_bouncer, "more lines follow; Ergo's znc.in caps are not a bouncer");
    note_cap_line(&mut c, Some("irc.test"), "LS", false, "sasl server-time", false);
    assert!(c.cap_ls_done && !c.behind_bouncer);
    note_cap_line(&mut c, Some("irc.test"), "NEW", false, "draft/bouncer-networks", false);
    assert!(c.behind_bouncer, "a bouncer capability announced later counts too");
    let mut z = IrcConnection::for_test("c2", "me", "bnc", 6667);
    z.cap_ls_done = false;
    note_cap_line(&mut z, Some("irc.znc.in"), "LS", false, "multi-prefix", false);
    assert!(z.cap_ls_done && z.behind_bouncer, "ZNC answers CAP itself");
}

#[tokio::test]
async fn the_viewers_user_at_host_must_match_the_holder() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    let bob_conn = f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    // No user@host seen for bob yet: nothing to compare.
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
    // The viewer's server shows bob as ~bob@real.host (a JOIN line).
    f.edit(&viewer, |c| observe_line(c, Some("bob!~bob@Real.Host"), "JOIN", &["#room".into()])).await;
    f.edit(&bob_conn, |c| c.self_userhost = "~bob@real.host".into()).await;
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1, "same user@host (host case-insensitive)");
    // Audit H (avatar.rs:658): the holder's own user@host differs (another upstream).
    f.edit(&bob_conn, |c| c.self_userhost = "~evil@fake.upstream".into()).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
    f.edit(&bob_conn, |c| c.self_userhost = String::new()).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty(), "unknown own user@host");
    f.edit(&bob_conn, |c| c.self_userhost = "~bob@real.host".into()).await;
    // A WHO reply with a newer user@host wins.
    f.edit(&viewer, |c| observe_line(c, Some("irc.test"), "352", &["alice".into(), "#room".into(), "~bob".into(), "moved.host".into(), "irc.test".into(), "bob".into(), "H".into(), "0 Bob".into()])).await;
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
}

#[tokio::test]
async fn own_avatar_survives_a_stale_host_after_a_colored_vhost_change() {
    let f = fixture();
    let alice_avatar = f.give_avatar("alice", [255, 0, 0]).await;
    let bob_avatar = f.give_avatar("bob", [0, 0, 255]).await;
    let alice = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    let bob = f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    let colored_host = "\x0304colored\x1f.host";
    let change = ["~alice".to_string(), colored_host.to_string()];
    f.edit(&alice, |c| {
        observe_line(c, Some("alice!~alice@old.host"), "CHGHOST", &change);
        c.adopt_self_chghost("alice", "~alice@old.host", "~alice", colored_host, false);
        assert_eq!(c.self_userhost, format!("~alice@{colored_host}"));
        // Simulate an out-of-date snapshot from an older irc-core.
        c.self_userhost = "~alice@old.host".into();
        c.seen_userhosts.note("bob", "~bob@bob.host");
    }).await;
    f.edit(&bob, |c| {
        observe_line(c, Some("alice!~alice@old.host"), "CHGHOST", &change);
        c.self_userhost = "~bob@bob.host".into();
    }).await;

    let own_view = f.lookup("alice", &alice, &["alice", "bob"]).await.unwrap();
    assert_eq!(own_view.get("alice"), Some(&alice_avatar));
    assert_eq!(own_view.get("bob"), Some(&bob_avatar));
    let other_view = f.lookup("bob", &bob, &["alice"]).await.unwrap();
    assert!(other_view.is_empty(), "other viewers still need a matching host");
}

#[tokio::test]
async fn accounts_without_an_avatar_count_for_ambiguity() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    f.add_conn("bob", "bob", "irc.test", 6667, &[]);
    assert_eq!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().len(), 1);
    // Audit H (avatar.rs:647): carol has no avatar but also holds "bob" on this host.
    f.add_conn("carol", "BOB", "irc.test", 7000, &[]);
    assert!(f.lookup("alice", &viewer, &["bob"]).await.unwrap().is_empty());
}

#[tokio::test]
async fn nothing_is_vouched_for_without_a_fresh_irc_core_link() {
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    let bob_conn = f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    let ask = |link: u64| {
        let nicks = vec!["bob".to_string()];
        let (c, o, s, a, v) = (f.connections.clone(), f.conn_owners.clone(), f.store.clone(), f.auth.clone(), viewer.clone());
        async move { discover(&c, &o, &s, &a, link, "alice", &v, &nicks).await.unwrap().len() }
    };
    assert_eq!(ask(1).await, 1);
    // Audit M (avatar.rs:656): irc-core is unreachable (no link): cached flags are stale.
    assert_eq!(ask(0).await, 0);
    // ...even for connections never synced on any link (synced_link 0 == link 0).
    f.edit(&viewer, |c| c.synced_link = 0).await;
    f.edit(&bob_conn, |c| c.synced_link = 0).await;
    assert_eq!(ask(0).await, 0);
    f.edit(&viewer, |c| c.synced_link = 1).await;
    f.edit(&bob_conn, |c| c.synced_link = 1).await;
    // A new link whose SessionSync has not arrived yet for these connections.
    assert_eq!(ask(2).await, 0);
    f.edit(&viewer, |c| c.synced_link = 2).await;
    assert_eq!(ask(2).await, 0, "the holder is not fresh yet");
    f.edit(&bob_conn, |c| c.synced_link = 2).await;
    assert_eq!(ask(2).await, 1);
}

#[test]
fn observed_user_at_hosts_follow_the_irc_lines() {
    let mut c = IrcConnection::for_test("c1", "me", "irc.test", 6667);
    let v = |c: &IrcConnection| c.seen_userhosts.latest_by(|n| n.to_ascii_lowercase());
    observe_line(&mut c, Some("Bob!~b@h1"), "PRIVMSG", &["#x".into(), "hi".into()]);
    assert_eq!(v(&c).get("bob").map(String::as_str), Some("~b@h1"));
    observe_line(&mut c, Some("bob!~b@h1"), "CHGHOST", &["~b".into(), "h2".into()]);
    assert_eq!(v(&c).get("bob").map(String::as_str), Some("~b@h2"));
    observe_line(&mut c, Some("bob!~b@h2"), "NICK", &["bobby".into()]);
    assert!(v(&c).get("bob").is_none());
    assert_eq!(v(&c).get("bobby").map(String::as_str), Some("~b@h2"));
    observe_line(&mut c, Some("srv"), "311", &["me".into(), "carol".into(), "~c".into(), "h3".into(), "*".into(), "Carol".into()]);
    assert_eq!(v(&c).get("carol").map(String::as_str), Some("~c@h3"));
    observe_line(&mut c, Some("srv"), "353", &["me".into(), "=".into(), "#x".into(), "@dave!~d@h4 +erin!e@h5 frank".into()]);
    assert_eq!(v(&c).get("dave").map(String::as_str), Some("~d@h4"));
    assert_eq!(v(&c).get("erin").map(String::as_str), Some("e@h5"));
    assert!(v(&c).get("frank").is_none());
    observe_line(&mut c, Some("bobby!~b@h2"), "QUIT", &["bye".into()]);
    assert!(v(&c).get("bobby").is_none());
    for i in 0..(SEEN_HOSTS_MAX + 10) {
        c.seen_userhosts.note(&format!("n{i}"), "u@h");
    }
    assert!(c.seen_userhosts.map.len() <= SEEN_HOSTS_MAX, "bounded");
    assert!(v(&c).contains_key(&format!("n{}", SEEN_HOSTS_MAX + 9)), "the newest are kept");
}

#[tokio::test]
async fn pictures_stop_as_soon_as_the_owner_is_being_deleted() {
    let f = fixture();
    let bob = f.auth.issue_session("bob");
    let meta = f.give_avatar("carol", [9, 9, 9]).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(f.route_state(), "");
    let _server = Server(tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); }));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let img = format!("http://{address}/avatar/{}?v={}", meta.token, meta.v);
    assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 200);
    f.auth.begin_account_deletion("carol").await;
    assert_eq!(client.get(&img).bearer_auth(&bob).send().await.unwrap().status(), 404);
}

// ─── Web restart: per-connection records ──────────────────────────────────────

#[test]
fn a_record_is_restored_only_for_the_same_irc_core_session() {
    let rec = SessionRecord { owner: "bob".into(), host: "irc.test".into(), port: 6667, bouncer: false, meta2: false };
    let same = ReplayEvidence { first_backlog: Some(false), restarted: false, no_backlog_info: false };
    let ep = Some(("IRC.Test.", 6667));
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, Some(same)), Some(false), "same session, plain");
    let bnc = SessionRecord { bouncer: true, ..rec.clone() };
    assert_eq!(restorable(Some(&bnc), Some("bob"), ep, Some(same)), Some(true), "a bouncer stays a bouncer");
    // Anything missing or different: not restored (fail closed).
    assert_eq!(restorable(None, Some("bob"), ep, Some(same)), None, "no record");
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, None), None, "no replay seen");
    assert_eq!(restorable(Some(&rec), Some("mallory"), ep, Some(same)), None, "another owner now");
    assert_eq!(restorable(Some(&rec), None, ep, Some(same)), None, "no owner");
    assert_eq!(restorable(Some(&rec), Some("bob"), Some(("other.test", 6667)), Some(same)), None, "another host");
    assert_eq!(restorable(Some(&rec), Some("bob"), Some(("irc.test", 6697)), Some(same)), None, "another port");
    assert_eq!(restorable(Some(&rec), Some("bob"), None, Some(same)), None, "endpoint unknown");
    let restarted = ReplayEvidence { restarted: true, ..same };
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, Some(restarted)), None, "irc-core reconnected while no web was attached");
    let truncated = ReplayEvidence { first_backlog: Some(true), ..same };
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, Some(truncated)), None, "unseen lines may have been evicted");
    let empty = ReplayEvidence { first_backlog: None, ..same };
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, Some(empty)), None, "nothing replayed");
    let old_core = ReplayEvidence { no_backlog_info: true, ..same };
    assert_eq!(restorable(Some(&rec), Some("bob"), ep, Some(old_core)), None, "an irc-core that does not report backlog");
}

#[test]
fn replayed_lines_tell_whether_the_session_restarted() {
    let id = uuid::Uuid::new_v4().to_string();
    let l = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
    note_replayed_line(&id, false, 100, "PRIVMSG", &l("#a hi"));
    note_replayed_line(&id, true, 101, "PRIVMSG", &l("#a hi"));
    note_replayed_line(&id, false, 102, "001", &l("me Welcome"));
    assert_eq!(take_replay_evidence(&id), Some(ReplayEvidence { first_backlog: Some(false), restarted: false, no_backlog_info: false }),
        "an already-delivered 001 is the session the previous web saw start");
    note_replayed_line(&id, false, 100, "PRIVMSG", &l("#a hi"));
    note_replayed_line(&id, true, 105, "CAP", &l("* LS :multi-prefix"));
    assert_eq!(take_replay_evidence(&id).map(|e| e.restarted), Some(true));
    note_replayed_line(&id, true, 100, "PRIVMSG", &l("#a hi"));
    assert_eq!(take_replay_evidence(&id).map(|e| e.first_backlog), Some(Some(true)));
    note_replayed_line(&id, false, 0, "PRIVMSG", &l("#a hi"));
    assert_eq!(take_replay_evidence(&id).map(|e| e.no_backlog_info), Some(true));
    assert_eq!(take_replay_evidence(&id), None);
}

#[tokio::test]
async fn records_are_bounded_by_saved_networks_cleared_and_persisted() {
    let f = fixture();
    let (a, b, gone) = (uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string());
    let owners: DashMap<String, String> = DashMap::new();
    owners.insert(a.clone(), "alice".into());
    owners.insert(b.clone(), "bob".into());
    let store = AvatarStore::load(f.dir.to_str().unwrap(), true).await;
    store.record_session(&a, "alice", ("IRC.Test.", 6667), false, &owners);
    store.record_session(&b, "mallory", ("irc.test", 6667), false, &owners);
    store.record_session(&gone, "alice", ("irc.test", 6667), false, &owners);
    assert_eq!(store.session(&a), Some(SessionRecord { owner: "alice".into(), host: "irc.test".into(), port: 6667, bouncer: false, meta2: false }));
    assert!(store.session(&b).is_none(), "only for the owner's own saved network");
    assert!(store.session(&gone).is_none(), "only for a saved network");
    store.record_session(&b, "bob", ("irc.test", 6697), false, &owners);
    store.mark_session_bouncer(&b);
    assert_eq!(store.session(&b).map(|r| r.bouncer), Some(true));
    // Persisted, and pruned at startup against the networks that still exist.
    let file = f.dir.join(SESSIONS_FILE);
    for _ in 0..50 {
        if std::fs::read_to_string(&file).map_or(false, |t| t.contains(&b) && t.contains("true")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let again = AvatarStore::load(f.dir.to_str().unwrap(), true).await;
    assert_eq!(again.session(&b).map(|r| r.bouncer), Some(true));
    owners.remove(&b);
    again.prune_sessions(&owners);
    assert!(again.session(&b).is_none() && again.session(&a).is_some());
    // Cleared on Dial / (re)connect / edit / removal, and on account purge.
    again.forget_session(&a);
    assert!(again.session(&a).is_none());
    again.record_session(&a, "alice", ("irc.test", 6667), false, &owners);
    again.purge_user("alice").await;
    assert!(again.session(&a).is_none());
    // Junk ids in the file are ignored.
    std::fs::write(&file, r#"{"../x":{"owner":"a","host":"h","port":1,"bouncer":false}}"#).unwrap();
    assert!(AvatarStore::load(f.dir.to_str().unwrap(), true).await.sessions.is_empty());
}


// ─── Re-check round (Codex) ───────────────────────────────────────────────────

#[test]
fn replayed_nick_history_never_rewrites_a_connections_identity() {
    // Codex re-check H avatar.rs:1005: Old renamed to Victim earlier; the attacker then took
    // Old. After a reattach the snapshot says this connection is Old (u@attacker); replaying
    // the history must not make it "be" Victim.
    let mut c = IrcConnection::for_test("c1", "Old", "irc.test", 6667);
    c.self_userhost = "u@attacker".into();
    assert!(!c.adopt_self_nick("Old", "Victim", "u@victim", true), "replayed :Old!u@victim NICK Victim");
    assert!(!c.adopt_self_nick("Evil", "Old", "u@attacker", true), "replayed :Evil!u@attacker NICK Old");
    assert_eq!((c.nick.as_str(), c.self_userhost.as_str()), ("Old", "u@attacker"));
    c.adopt_self_join_userhost("Old", "u@victim", true);
    c.adopt_self_chghost("Old", "u@attacker", "u", "victim", true);
    assert_eq!(c.self_userhost, "u@attacker", "replayed JOIN / CHGHOST neither");
    // Live lines still work, under the #30 ident rule.
    assert!(!c.adopt_self_nick("Old", "Victim", "x@victim", false), "another ident");
    assert!(c.adopt_self_nick("Old", "New", "u@attacker", false));
    assert_eq!(c.nick, "New");
    c.adopt_self_chghost("New", "u@attacker", "u", "cloak", false);
    assert_eq!(c.self_userhost, "u@cloak");
}

#[tokio::test]
async fn nothing_is_vouched_for_until_the_attach_replay_is_over() {
    use crate::ipc_client::attached_link_of;
    assert_eq!(attached_link_of(0, 0), 0, "no link");
    assert_eq!(attached_link_of(3, 2), 0, "link 3 still replaying (AttachComplete handled for link 2)");
    assert_eq!(attached_link_of(3, 3), 3);
    let f = fixture();
    f.give_avatar("bob", [0, 0, 255]).await;
    let viewer = f.add_conn("alice", "alice", "irc.test", 6667, &[("#room", ROOM)]);
    f.add_conn("bob", "bob", "irc.test", 6667, &[("#room", ROOM)]);
    let nicks = vec!["bob".to_string()];
    let during = discover(&f.connections, &f.conn_owners, &f.store, &f.auth, attached_link_of(1, 0), "alice", &viewer, &nicks).await.unwrap();
    assert!(during.is_empty());
    let after = discover(&f.connections, &f.conn_owners, &f.store, &f.auth, attached_link_of(1, 1), "alice", &viewer, &nicks).await.unwrap();
    assert_eq!(after.len(), 1);
}

#[test]
fn replayed_cap_lines_only_ever_add_restrictions() {
    // Codex re-check M avatar.rs:383: a replayed final LS fragment (earlier ones evicted)
    // must not make a connection "negotiated and clean".
    let mut c = IrcConnection::for_test("c1", "me", "bnc", 6667);
    c.cap_ls_done = false;
    note_cap_line(&mut c, Some("bnc"), "LS", false, "sasl server-time", true);
    assert!(!c.cap_ls_done && !c.behind_bouncer, "a replayed final fragment proves nothing");
    note_cap_line(&mut c, Some("bnc"), "NEW", false, "soju.im/bouncer-networks", true);
    assert!(c.behind_bouncer, "but a replayed bouncer sign counts");
    // Restoring a saved record keeps any bouncer mark: saved, or added by replay.
    let mut r = IrcConnection::for_test("c2", "me", "bnc", 6667);
    r.cap_ls_done = false;
    assert!(apply_restore(&mut r, Some(true)));
    assert!(r.cap_ls_done && r.behind_bouncer, "saved bouncer=true");
    let mut r2 = IrcConnection::for_test("c3", "me", "bnc", 6667);
    r2.cap_ls_done = false;
    r2.behind_bouncer = true;
    assert!(apply_restore(&mut r2, Some(false)));
    assert!(r2.behind_bouncer, "a bouncer mark from replay is never cleared by a clean record");
    let mut r3 = IrcConnection::for_test("c4", "me", "bnc", 6667);
    r3.cap_ls_done = false;
    assert!(!apply_restore(&mut r3, None) && !r3.cap_ls_done, "no decision, no restore");
    r3.registered = false;
    assert!(!apply_restore(&mut r3, Some(false)), "not live");
}

// ─── Sharing with other servers (v2) ──────────────────────────────────────────

#[tokio::test]
async fn a_first_avatar_shares_and_the_public_id_rotates() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example/cryptirc".into()));
    let m = f.give_avatar("alice", [200, 10, 10]).await;
    assert!(m.share && valid_token(&m.pub_id) && m.pub_id != m.token);
    let url = f.store.public_url("alice").unwrap();
    assert_eq!(url, format!("https://chat.example/cryptirc/avatar/pub/{}-{}.png", m.pub_id, m.v));
    assert_eq!(f.store.owner_of_pub(&m.pub_id).as_deref(), Some("alice"));
    // A replacement keeps the choice and the id (the URL changes with the version).
    let m2 = f.give_avatar("alice", [10, 200, 10]).await;
    assert_eq!((m2.share, m2.pub_id.as_str()), (true, m.pub_id.as_str()));
    assert_ne!(f.store.public_url("alice").unwrap(), url);
    // Off: the id is gone for good; on again: a new one.
    let off = f.store.set_share("alice", false).await.unwrap();
    assert!(!off.share && off.pub_id.is_empty() && f.store.public_url("alice").is_none());
    assert!(f.store.owner_of_pub(&m.pub_id).is_none());
    let on = f.store.set_share("alice", true).await.unwrap();
    assert!(on.share && valid_token(&on.pub_id) && on.pub_id != m.pub_id);
    // Hidden from local users → not shared either; avatars off → nothing; no base → nothing.
    f.store.set_visible("alice", false).await.unwrap();
    assert!(f.store.public_url("alice").is_none());
    f.store.set_visible("alice", true).await.unwrap();
    f.store.set_enabled(false);
    assert!(f.store.public_url("alice").is_none());
    f.store.set_enabled(true);
    f.store.set_public_base(None);
    assert!(f.store.public_url("alice").is_none());
    // Removal forgets the id; a reload indexes it again.
    f.store.set_public_base(Some("https://chat.example".into()));
    let pid = f.store.meta("alice").unwrap().pub_id;
    let reloaded = AvatarStore::load(f.dir.to_str().unwrap(), true).await;
    assert_eq!(reloaded.owner_of_pub(&pid).as_deref(), Some("alice"));
    assert!(f.store.remove("alice").await);
    assert!(f.store.owner_of_pub(&pid).is_none());
}

#[tokio::test]
async fn an_avatar_saved_before_sharing_existed_is_not_shared() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example".into()));
    let m = f.give_avatar("bob", [1, 2, 3]).await;
    // A v1 avatar.json (no share / pub_id fields).
    let legacy = serde_json::json!({ "token": m.token, "v": m.v, "visible": true });
    std::fs::write(f.dir.join("users/bob/avatar.json"), legacy.to_string()).unwrap();
    let store = AvatarStore::load(f.dir.to_str().unwrap(), true).await;
    store.set_public_base(Some("https://chat.example".into()));
    let meta = store.meta("bob").unwrap();
    assert!(!meta.share && meta.pub_id.is_empty());
    assert!(store.public_url("bob").is_none());
    // A replacement upload keeps that choice.
    let p = encode(&DynamicImage::ImageRgb8(RgbImage::from_pixel(16, 16, Rgb([9, 9, 9]))), ImageFormat::Png);
    let m2 = store.save(&f.auth, "bob", f.auth.account_epoch("bob"), process_image(&p).unwrap(), true).await.unwrap();
    assert!(!m2.share);
    // A malformed public id makes the file unreadable rather than half-trusted.
    let bad = serde_json::json!({ "token": m.token, "v": m.v, "visible": true, "share": true, "pub_id": "../x" });
    std::fs::write(f.dir.join("users/bob/avatar.json"), bad.to_string()).unwrap();
    assert!(read_meta(&f.dir.join("users/bob/avatar.json")).await.is_none());
}

#[tokio::test]
async fn the_public_picture_is_served_only_while_shared() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example".into()));
    let m = f.give_avatar("alice", [200, 10, 10]).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(f.route_state(), "/cryptirc");
    let _srv = Server(tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }));
    let http = reqwest::Client::new();
    let url = |pid: &str, v: &str| format!("http://{}/cryptirc/avatar/pub/{}-{}.png", addr, pid, v);
    let r = http.get(url(&m.pub_id, &m.v)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    assert_eq!(h.get("content-type").unwrap(), "image/png");
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("cache-control").unwrap(), "public, max-age=300");
    assert_eq!(h.get("etag").unwrap().to_str().unwrap(), format!("\"{}\"", m.v));
    let body = r.bytes().await.unwrap();
    assert_eq!(image::load_from_memory(&body).unwrap().width(), SIZE_LARGE);
    let r = http.get(url(&m.pub_id, &m.v)).header("if-none-match", format!("\"{}\"", m.v)).send().await.unwrap();
    assert_eq!(r.status(), 304);
    // Wrong version / token-as-id / junk: 404, never cached.
    for (pid, v) in [(m.pub_id.as_str(), "0000000000000000"), (m.token.as_str(), m.v.as_str()), ("x", "y")] {
        let r = http.get(url(pid, v)).send().await.unwrap();
        assert_eq!(r.status(), 404, "{pid}-{v}");
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    }
    // Hidden, disabled, avatars off, sharing off: 404.
    f.store.set_visible("alice", false).await.unwrap();
    assert_eq!(http.get(url(&m.pub_id, &m.v)).send().await.unwrap().status(), 404);
    f.store.set_visible("alice", true).await.unwrap();
    f.store.set_enabled(false);
    assert_eq!(http.get(url(&m.pub_id, &m.v)).send().await.unwrap().status(), 404);
    f.store.set_enabled(true);
    assert_eq!(http.get(url(&m.pub_id, &m.v)).send().await.unwrap().status(), 200);
    std::fs::write(f.dir.join("users/alice.json"), r#"{"username":"alice","email":"","password_hash":"x","verified":false,"created_at":0,"disabled":true}"#).unwrap();
    assert_eq!(http.get(url(&m.pub_id, &m.v)).send().await.unwrap().status(), 404, "disabled owner");
    let f2 = fixture();
    f2.store.set_public_base(Some("https://chat.example".into()));
    let m2 = f2.give_avatar("bob", [1, 1, 1]).await;
    f2.store.set_share("bob", false).await.unwrap();
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let app2 = router(f2.route_state(), "");
    let _srv2 = Server(tokio::spawn(async move { axum::serve(listener2, app2).await.unwrap() }));
    assert_eq!(http.get(format!("http://{}/avatar/pub/{}-{}.png", addr2, m2.pub_id, m2.v)).send().await.unwrap().status(), 404);
}

#[tokio::test]
async fn sharing_settings_and_remote_lookups_through_the_routes() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(f.route_state(), "/cryptirc");
    let _srv = Server(tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }));
    let http = reqwest::Client::new();
    let tok = f.auth.issue_session("alice");
    f.give_avatar("alice", [5, 5, 5]).await;
    let me = http.get(format!("http://{}/cryptirc/api/avatar/me", addr)).bearer_auth(&tok).send().await.unwrap().json_value().await;
    assert_eq!((me["share"].as_bool(), me["share_available"].as_bool()), (Some(true), Some(true)));
    assert!(me["public_url"].as_str().unwrap().starts_with("https://chat.example/avatar/pub/"));
    let me = http.put(format!("http://{}/cryptirc/api/avatar/me", addr)).bearer_auth(&tok).header("content-type", "application/json").body(serde_json::json!({"share": false}).to_string()).send().await.unwrap().json_value().await;
    assert_eq!((me["share"].as_bool(), me["public_url"].is_null(), me["visible"].as_bool()), (Some(false), true, Some(true)));
    let me = http.put(format!("http://{}/cryptirc/api/avatar/me", addr)).bearer_auth(&tok).header("content-type", "application/json").body(serde_json::json!({"visible": false}).to_string()).send().await.unwrap().json_value().await;
    assert_eq!((me["share"].as_bool(), me["visible"].as_bool()), (Some(false), Some(false)));
    // A remote announce learned on alice's connection: answered once the picture is cached.
    let cid = f.add_conn("alice", "alice", "irc.test", 6667, &[("#x", &["alice", "bob", "carol"])]);
    f.edit(&cid, |c| {
        c.seen_userhosts.note("bob", "u@bob.host");
        c.avx.learn("bob", remote::Binding { url: "http://127.0.0.1:9/b.png".into(), userhost: "u@bob.host".into(), source: remote::Source::Tag, at: Instant::now() });
    })
    .await;
    let ask = |nicks: serde_json::Value, probe: serde_json::Value| {
        let (http, tok, cid) = (http.clone(), tok.clone(), cid.clone());
        async move {
            http.post(format!("http://{}/cryptirc/api/avatar/lookup", addr)).bearer_auth(&tok).header("content-type", "application/json").body(serde_json::json!({"conn_id": cid, "nicks": nicks, "probe": probe}).to_string()).send().await.unwrap().json_value().await
        }
    };
    let d = ask(serde_json::json!(["bob", "carol", "zed"]), serde_json::json!([])).await;
    assert!(d["avatars"].get("bob").is_none());
    assert_eq!(d["pending"], serde_json::json!(["bob"]), "the fetch started (it will fail: port 9)");
    // The user@host the connection now shows for bob differs: the announce is dropped.
    f.edit(&cid, |c| c.seen_userhosts.note("bob", "other@else")).await;
    let d = ask(serde_json::json!(["bob"]), serde_json::json!([])).await;
    assert_eq!(d["pending"], serde_json::json!([]));
    assert!(f.connections.get(&cid).unwrap().lock().await.avx.binding("bob").is_none());
    // Nicks outside the viewer's channels are never answered or queried.
    let d = ask(serde_json::json!(["zed"]), serde_json::json!(["zed"])).await;
    assert_eq!(d["pending"], serde_json::json!([]));
}

/// gh0st's rule: what a viewer shares (nothing, sharing / visibility off, an avatar an admin
/// removed) and whether the viewer's own connection goes through a bouncer never decide
/// what the viewer SEES of other servers' users — only the admin switch (and the app's "Show
/// other people's avatars") do.
#[tokio::test]
async fn viewers_see_remote_avatars_whatever_their_own_settings() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example".into()));
    let url = "https://remote.example/avatar/pub/aa-bb.png";
    let (rid, v) = f.remote.test_ready(url).await;
    f.give_avatar("bob", [1, 2, 3]).await;
    f.store.set_share("bob", false).await.unwrap();
    f.store.set_visible("bob", false).await.unwrap();
    f.give_avatar("alice", [4, 5, 6]).await;
    assert!(f.store.remove("alice").await, "what DELETE /admin/user/alice/avatar does");
    let mut conns = Vec::new();
    // carol: no avatar; bob: sharing and visibility off; alice: avatar removed.
    for viewer in ["carol", "bob", "alice"] {
        let cid = f.add_conn(viewer, viewer, "irc.test", 6667, &[("#x", &[viewer, "remy"])]);
        f.edit(&cid, |c| {
            c.seen_userhosts.note("remy", "r@remote.host");
            c.avx.learn("remy", remote::Binding { url: url.into(), userhost: "r@remote.host".into(), source: remote::Source::Tag, at: Instant::now() });
        })
        .await;
        let got = remote::resolve(&f.route_state(), viewer, &cid, &["remy".to_string()], &[], &HashSet::new()).await;
        assert_eq!(got.found.get("remy"), Some(&(rid.clone(), v.clone(), "remote.example".to_string())), "{viewer} sees remy's avatar");
        conns.push((viewer, cid));
    }
    // A connection through a bouncer (or not classified) gets no remote avatars at all — v1's
    // bouncer exclusion (codex astra re-check 2), whatever is stored; nothing is asked either.
    let bnc = f.add_conn("mallory", "mallory", "irc.test", 6667, &[("#x", &["mallory", "remy"])]);
    f.edit(&bnc, |c| {
        c.behind_bouncer = true;
        c.seen_userhosts.note("remy", "r@remote.host");
        c.avx.learn("remy", remote::Binding { url: url.into(), userhost: "r@remote.host".into(), source: remote::Source::Tag, at: Instant::now() });
    })
    .await;
    let got = remote::resolve(&f.route_state(), "mallory", &bnc, &["remy".to_string()], &["remy".to_string()], &HashSet::new()).await;
    assert!(got.found.is_empty() && got.pending.is_empty(), "bouncer viewer: nothing shown, nothing asked");
    // A binding without a known user@host, or one the connection no longer shows, is never
    // shown (codex astra re-check 2 M remote.rs:583).
    let (_, carol_cid) = conns[0].clone();
    f.edit(&carol_cid, |c| {
        c.avx.learn("remy", remote::Binding { url: url.into(), userhost: String::new(), source: remote::Source::Meta, at: Instant::now() });
    })
    .await;
    assert!(remote::resolve(&f.route_state(), "carol", &carol_cid, &["remy".to_string()], &[], &HashSet::new()).await.found.is_empty(), "empty user@host");
    f.edit(&carol_cid, |c| {
        c.avx.learn("remy", remote::Binding { url: url.into(), userhost: "r@remote.host".into(), source: remote::Source::Tag, at: Instant::now() });
        c.seen_userhosts.forget("remy");
    })
    .await;
    assert!(remote::resolve(&f.route_state(), "carol", &carol_cid, &["remy".to_string()], &[], &HashSet::new()).await.found.is_empty(), "user@host no longer known");
    f.edit(&carol_cid, |c| {
        c.seen_userhosts.note("remy", "r@remote.host");
        c.avx.learn("remy", remote::Binding { url: url.into(), userhost: "r@remote.host".into(), source: remote::Source::Tag, at: Instant::now() });
    })
    .await;
    // Through the route too.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(f.route_state(), "/cryptirc");
    let _srv = Server(tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }));
    let http = reqwest::Client::new();
    let (viewer, cid) = conns[0].clone();
    let tok = f.auth.issue_session(viewer);
    let d = http
        .post(format!("http://{}/cryptirc/api/avatar/lookup", addr))
        .bearer_auth(&tok)
        .header("content-type", "application/json")
        .body(serde_json::json!({"conn_id": cid, "nicks": ["remy"]}).to_string())
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(d["avatars"]["remy"]["r"].as_str(), Some(rid.as_str()));
    let pic = http.get(format!("http://{}/cryptirc/avatar/remote/{}?v={}&s=48", addr, rid, v)).bearer_auth(&tok).send().await.unwrap();
    assert_eq!((pic.status().as_u16(), pic.headers().get("cache-control").unwrap().to_str().unwrap().to_string()), (200, "private, no-store".to_string()));
    assert_eq!(http.get(format!("http://{}/cryptirc/avatar/remote/{}?v={}", addr, rid, v)).send().await.unwrap().status(), 401, "sessions only");
    // Only the admin switch stops it.
    f.store.set_enabled(false);
    for (viewer, cid) in &conns {
        let got = remote::resolve(&f.route_state(), viewer, cid, &["remy".to_string()], &[], &HashSet::new()).await;
        assert!(got.found.is_empty(), "{viewer}: avatars off");
    }
}

/// Codex astra M ipc_client.rs:475: what remote avatars learned survives an Attach only when
/// the replay proves the same irc-core session.
#[test]
fn reattach_keeps_remote_announces_only_with_proven_continuity() {
    let b = || remote::Binding { url: "https://f.example/a.png".into(), userhost: String::new(), source: remote::Source::Meta, at: Instant::now() };
    let same = ReplayEvidence { first_backlog: Some(false), restarted: false, no_backlog_info: false };
    for (ev, keep) in [
        (Some(same), true),
        (None, false),
        (Some(ReplayEvidence { restarted: true, ..same }), false),
        (Some(ReplayEvidence { first_backlog: Some(true), ..same }), false),
        (Some(ReplayEvidence { no_backlog_info: true, ..same }), false),
        (Some(ReplayEvidence { first_backlog: None, ..same }), false),
    ] {
        let mut c = IrcConnection::for_test("c1", "me", "irc.test", 6667);
        c.avx.learn("bob", b());
        c.avx.meta2_on = true;
        c.avx.client_tag_deny = Some("*,-x".into());
        let dropped = remote_after_attach(&mut c, ev);
        assert_eq!((dropped, c.avx.binding("bob").is_some(), c.avx.meta2_on), (!keep, keep, keep), "{ev:?}");
        assert_eq!(c.avx.client_tag_deny.as_deref(), Some("*,-x"), "ISUPPORT stays");
    }
}

/// Codex astra M app.js:9931: a FIRST avatar is public only after the owner agreed in the
/// upload flow (?share=1); a replacement keeps the choice.
#[tokio::test]
async fn a_first_upload_is_shared_only_with_consent() {
    let f = fixture();
    f.store.set_public_base(Some("https://chat.example".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(f.route_state(), "/cryptirc");
    let _srv = Server(tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }));
    let http = reqwest::Client::new();
    let tok = f.auth.issue_session("alice");
    let png = encode(&DynamicImage::ImageRgb8(RgbImage::from_pixel(32, 32, Rgb([9, 99, 9]))), ImageFormat::Png);
    let up = |q: &'static str| {
        let (http, tok, png) = (http.clone(), tok.clone(), png.clone());
        async move { http.post(format!("http://{}/cryptirc/api/avatar/me{}", addr, q)).bearer_auth(&tok).header("content-type", "image/png").body(png).send().await.unwrap().json_value().await }
    };
    let me = up("").await;
    assert_eq!((me["share"].as_bool(), me["public_url"].is_null()), (Some(false), true), "no consent: not public");
    assert!(f.store.public_url("alice").is_none());
    http.delete(format!("http://{}/cryptirc/api/avatar/me", addr)).bearer_auth(&tok).send().await.unwrap();
    let me = up("?share=1").await;
    assert_eq!(me["share"].as_bool(), Some(true), "consent given");
    assert!(me["public_url"].as_str().unwrap().starts_with("https://chat.example/avatar/pub/"));
    let me = up("").await;
    assert_eq!(me["share"].as_bool(), Some(true), "a replacement keeps the choice");
    http.put(format!("http://{}/cryptirc/api/avatar/me", addr)).bearer_auth(&tok).header("content-type", "application/json").body(r#"{"share":false}"#).send().await.unwrap();
    let me = up("?share=1").await;
    assert_eq!(me["share"].as_bool(), Some(false), "share=1 never overrides a replacement's choice");
}

/// Codex astra L remote.rs:1056: account status comes from disk before an announce, and bans
/// are loaded at startup.
#[tokio::test]
async fn disabled_accounts_never_announce() {
    let f = fixture();
    assert!(remote::owner_active(&f.auth, "alice").await);
    std::fs::write(f.dir.join("users/alice.json"), r#"{"username":"alice","email":"","password_hash":"x","verified":false,"created_at":0,"disabled":true}"#).unwrap();
    assert!(!remote::owner_active(&f.auth, "alice").await, "disabled on disk");
    assert!(!remote::owner_active(&f.auth, "nobody").await, "no such account");
    let fresh = AuthManager::new(f.dir.to_str().unwrap()).unwrap();
    assert!(!fresh.is_disabled_cached("alice"), "a new process knows nothing yet");
    assert_eq!(fresh.load_disabled_users().await, 1);
    assert!(fresh.is_disabled_cached("alice") && !fresh.is_disabled_cached("bob"));
}

/// Codex astra re-check 2 L avatar.rs:448: the ACK of draft/metadata-2 marks the session
/// record — or recreates it after a reattach dropped it, conservatively (bouncer: true).
#[tokio::test]
async fn the_metadata_ack_recreates_the_session_record() {
    let f = fixture();
    let a = f.add_conn("alice", "alice", "irc.test", 6667, &[]);
    f.store.ensure_session_meta2(&a, "alice", ("irc.test", 6667), &f.conn_owners);
    assert_eq!(f.store.session(&a), Some(SessionRecord { owner: "alice".into(), host: "irc.test".into(), port: 6667, bouncer: true, meta2: true }), "created, unknown = bouncer");
    f.store.record_session(&a, "alice", ("irc.test", 6667), false, &f.conn_owners);
    assert_eq!(f.store.session(&a).map(|r| (r.bouncer, r.meta2)), Some((false, false)), "a live CAP LS records the truth");
    f.store.ensure_session_meta2(&a, "alice", ("irc.test", 6667), &f.conn_owners);
    assert_eq!(f.store.session(&a).map(|r| (r.bouncer, r.meta2)), Some((false, true)), "marked");
    f.store.ensure_session_meta2(&a, "bob", ("irc.test", 6667), &f.conn_owners);
    let b = uuid::Uuid::new_v4().to_string();
    f.store.ensure_session_meta2(&b, "alice", ("irc.test", 6667), &f.conn_owners);
    assert!(f.store.session(&b).is_none(), "only for a saved network of that owner");
}

#[test]
fn daemon_facts_match_live_avatar_classification() {
    use cryptirc::ipc::RegistrationFacts;
    for (source, caps, tokens, answered, bouncer) in [
        ("irc.test", "sasl=PLAIN znc.in/playback znc.in/self-message", "CLIENTTAGDENY=* CASEMAPPING=ascii", true, false),
        ("irc.test", "znc.in/batch=value", "", true, true),
        ("irc.test", "soju.im/bouncer-networks=value", "", true, true),
        ("irc.znc.in", "multi-prefix", "", true, true),
        ("irc.test", "server-time", "BOUNCER_NETID=42", true, true),
        ("irc.test", "", "CLIENTTAGDENY=*", false, false),
    ] {
        let isupport: Vec<String> = tokens.split_whitespace().map(str::to_string).collect();
        let mut live = IrcConnection::for_test("live", "me", "irc.test", 6667);
        live.cap_ls_done = false;
        if answered { note_cap_line(&mut live, Some(source), "LS", false, caps, false); }
        let params: Vec<String> = std::iter::once("me".to_string()).chain(isupport.iter().cloned()).collect();
        note_isupport_line(&mut live, &params);
        let facts = RegistrationFacts { caps: caps.split_whitespace().map(str::to_string).collect(),
            cap_ls_done: answered, server_name: Some(source.into()), isupport, ..Default::default() };
        let mut restored = IrcConnection::for_test("restored", "me", "irc.test", 6667);
        restored.cap_ls_done = false;
        apply_registration_facts(&mut restored, &facts);
        assert_eq!((restored.cap_ls_done, restored.behind_bouncer), (live.cap_ls_done, live.behind_bouncer));
        assert_eq!(restored.avx.client_tag_deny, live.avx.client_tag_deny);
        assert_eq!(remote::restricted(&restored), !answered || bouncer);
    }
}

#[test]
fn registration_merges_live_saved_and_replayed_evidence_without_clearing_it() {
    use cryptirc::ipc::RegistrationFacts;
    let facts = RegistrationFacts { caps: vec!["server-time".into()], cap_ls_done: true,
        isupport: vec!["CLIENTTAGDENY=*".into(), "CASEMAPPING=ascii".into()], ..Default::default() };
    for saved_bouncer in [false, true] {
        let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
        c.cap_ls_done = false;
        if saved_bouncer { assert!(apply_restore(&mut c, Some(true))); }
        crate::ipc_client::apply_session_registration(&mut c, Some(&facts), "");
        assert!(c.cap_ls_done);
        assert_eq!(c.behind_bouncer, saved_bouncer);
        assert_eq!(c.casemapping, cryptirc::ircproto::CaseMapping::Ascii);
        assert!(!c.avx.tags_allowed());
        // Original replay rules still apply: 005 updates the policy, CAP adds bouncer
        // evidence, and a replayed final LS cannot prove negotiation by itself.
        note_isupport_line(&mut c, &["me".into(), "-CLIENTTAGDENY".into(), "BOUNCER_NETID=old".into()]);
        assert!(c.behind_bouncer && c.avx.tags_allowed());
        note_cap_line(&mut c, Some("irc.znc.in"), "LS", false, "znc.in/batch", true);
        apply_registration_facts(&mut c, &facts);
        assert!(c.behind_bouncer && !c.avx.tags_allowed());
        apply_registration_facts(&mut c, &RegistrationFacts::default());
        assert!(c.cap_ls_done && c.behind_bouncer && !c.avx.tags_allowed());
        assert!(!apply_restore(&mut c, Some(false)), "saved records cannot loosen facts");
    }
    for via_cap in [false, true] {
        let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
        c.cap_ls_done = false;
        apply_registration_facts(&mut c, &RegistrationFacts::default());
        note_cap_line(&mut c, Some("irc.test"), "LS", false, "server-time", true);
        assert!(!c.cap_ls_done);
        note_cap_line(&mut c, Some("irc.test"), "LS", false, "server-time", false);
        assert!(c.cap_ls_done, "live LS works even with unanswered daemon facts");
        if via_cap {
            note_cap_line(&mut c, Some("irc.znc.in"), "NEW", false, "znc.in/batch", false);
        } else {
            note_isupport_line(&mut c, &["me".into(), "BOUNCER_NETID=new".into(), "CLIENTTAGDENY=*".into()]);
        }
        apply_registration_facts(&mut c, &RegistrationFacts::default());
        assert!(c.cap_ls_done && c.behind_bouncer, "lagging snapshots cannot erase live evidence");
    }
}

#[test]
fn sessionsync_casemapping_corrects_live_005_with_or_without_epochs() {
    use cryptirc::{ipc::RegistrationFacts, ircproto::CaseMapping};
    let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
    for epoch in [0, 11, 11, 12] {
        let facts = RegistrationFacts { session_epoch: epoch,
            isupport: vec!["CASEMAPPING=rfc1459".into()], ..Default::default() };
        // The live 005 handler updates both mapping views. SessionSync must still
        // correct them, even in the same epoch and with a stale facts token.
        c.note_server_casemapping(CaseMapping::StrictRfc1459);
        c.set_casemapping(CaseMapping::StrictRfc1459);
        crate::ipc_client::apply_session_registration(&mut c, Some(&facts), "ascii");
        assert_eq!(c.server_casemapping, Some(CaseMapping::Ascii));
        assert_eq!(c.casemapping, CaseMapping::Ascii);
    }
    for name in ["#[room]", "#{room}"] {
        c.channels.insert(name.into(), crate::irc::ChannelState {
            name: name.into(), topic: String::new(), names: vec![], key: None,
        });
    }
    let stale = RegistrationFacts { session_epoch: 12, isupport: vec!["CASEMAPPING=rfc1459".into()], ..Default::default() };
    crate::ipc_client::apply_session_registration(&mut c, Some(&stale), "ascii");
    assert_eq!(c.channels.len(), 2, "a stale facts mapping must never temporarily merge distinct channels");
    crate::ipc_client::apply_session_registration(&mut c, None, "rfc1459");
    assert_eq!(c.casemapping, CaseMapping::Rfc1459);
}

#[test]
fn truncated_registration_keeps_avatar_tags_denied_across_sync_and_restart() {
    use cryptirc::ipc::RegistrationFacts;
    let deny = format!("cryptirc.com/avatar,{}", "other/tag,".repeat(300));
    let params = vec!["me".into(), format!("CLIENTTAGDENY={deny}")];
    // Overflow can leave either no token or an older token that allows our tag.
    for isupport in [vec![], vec!["CLIENTTAGDENY=other/tag".into()]] {
        let facts = RegistrationFacts { cap_ls_done: true, truncated: true, isupport, ..Default::default() };
        let mut live = IrcConnection::for_test("live", "me", "irc.test", 6667);
        note_isupport_line(&mut live, &params);
        let before = live.avx.client_tag_deny.clone();
        assert!(!live.avx.tags_allowed());
        apply_registration_facts(&mut live, &facts); // SessionSync after live input
        assert_eq!(live.avx.client_tag_deny, before);
        assert!(!live.avx.tags_allowed());

        // A restarted web has no live denial and may have no registration in replay.
        let mut restarted = IrcConnection::for_test("restart", "me", "irc.test", 6667);
        apply_registration_facts(&mut restarted, &facts);
        assert!(!restarted.avx.tags_allowed());
        for c in [&mut live, &mut restarted] {
            note_isupport_line(c, &["me".into(), "-CLIENTTAGDENY".into()]);
            c.avx.drop_unproven(); // attach cleanup must retain the overflow denial
            assert!(!c.avx.tags_allowed());
            // The daemon also sends snapshots BEFORE forwarding their live 005.
            note_isupport_line(c, &params);
            note_isupport_line(c, &["me".into(), "CLIENTTAGDENY=*,-cryptirc.com/avatar".into()]);
            assert!(!c.avx.tags_allowed(), "live exemptions cannot undo overflow");
            apply_registration_facts(c, &facts);
            assert!(!c.avx.tags_allowed());
            c.avx.reset(); // a new IRC session must not inherit the overflow
            assert!(c.avx.tags_allowed());
        }
    }
}

#[test]
fn oversized_clienttagdeny_fails_closed_in_live_and_complete_registration() {
    use cryptirc::ipc::RegistrationFacts;
    for (deny, allowed) in [
        ("x".repeat(1024), true), // Exactly at the bound: keep the complete value.
        ("x".repeat(1025), false), // Every overlong value must deny all.
        (format!("{}cryptirc.com/avatar", "other/tag,".repeat(102)), false), // Cut inside the denial.
        (format!("{}cryptirc.com/avatar", "other/tag,".repeat(103)), false), // Denial after the cut.
        (format!("*,-cryptirc.com/avatar,{}cryptirc.com/avatar", "other/tag,".repeat(103)), false),
    ] {
        let token = format!("CLIENTTAGDENY={deny}");
        let mut live = IrcConnection::for_test("live", "me", "irc.test", 6667);
        note_isupport_line(&mut live, &["me".into(), token.clone()]);
        assert_eq!(live.avx.tags_allowed(), allowed);
        assert_eq!(live.avx.client_tag_deny.as_deref(), Some(if allowed { deny.as_str() } else { "*" }));

        // Complete daemon facts use the same bound, independently of snapshot overflow.
        let facts = RegistrationFacts { cap_ls_done: true, isupport: vec![token], ..Default::default() };
        let mut restored = IrcConnection::for_test("restored", "me", "irc.test", 6667);
        apply_registration_facts(&mut restored, &facts);
        assert_eq!(restored.avx.client_tag_deny, live.avx.client_tag_deny);
        assert_eq!(restored.avx.tags_allowed(), allowed);
    }
}

#[test]
fn complete_registration_fills_tag_policy_but_never_loosens_live_denial_or_overflow() {
    use cryptirc::ipc::RegistrationFacts;
    for (token, deny, allowed) in [
        (Some("CLIENTTAGDENY=cryptirc.com/avatar,other/tag"), Some("cryptirc.com/avatar,other/tag"), false),
        (Some("CLIENTTAGDENY=*,-cryptirc.com/avatar"), Some("*,-cryptirc.com/avatar"), true),
        (None, None, true),
    ] {
        let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
        let facts = RegistrationFacts { cap_ls_done: true,
            isupport: token.into_iter().map(str::to_string).collect(), ..Default::default() };
        apply_registration_facts(&mut c, &facts);
        assert_eq!(c.avx.client_tag_deny.as_deref(), deny);
        assert_eq!(c.avx.tags_allowed(), allowed);
        note_isupport_line(&mut c, &["me".into(), "CLIENTTAGDENY=*".into()]);
        apply_registration_facts(&mut c, &facts);
        assert_eq!(c.avx.client_tag_deny.as_deref(), Some("*"));
        assert!(!c.avx.tags_allowed());
        // An explicit live withdrawal is still handled as in v0.5.10.
        note_isupport_line(&mut c, &["me".into(), "-CLIENTTAGDENY".into()]);
        assert!(c.avx.tags_allowed());
        apply_registration_facts(&mut c, &RegistrationFacts { truncated: true, ..Default::default() });
        apply_registration_facts(&mut c, &facts);
        assert!(!c.avx.tags_allowed(), "complete facts cannot clear session overflow");
    }
    let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
    note_isupport_line(&mut c, &["me".into(), "CLIENTTAGDENY=*,-cryptirc.com/avatar".into()]);
    apply_registration_facts(&mut c, &RegistrationFacts { isupport: vec!["CLIENTTAGDENY=cryptirc.com/avatar".into()], ..Default::default() });
    assert!(!c.avx.tags_allowed(), "facts may add a restriction to a live exemption");
}

#[test]
fn daemon_classification_refreshes_session_record_and_preserves_metadata() {
    let f = fixture();
    f.conn_owners.insert("c".into(), "alice".into());
    f.store.refresh_session("c", "alice", ("irc.test", 6667), false, &f.conn_owners);
    assert!(!f.store.session("c").unwrap().bouncer);
    f.store.ensure_session_meta2("c", "alice", ("irc.test", 6667), &f.conn_owners);
    f.store.refresh_session("c", "alice", ("irc.test", 6667), true, &f.conn_owners);
    let record = f.store.session("c").unwrap();
    assert!(record.bouncer && record.meta2);
    f.store.refresh_session("c", "alice", ("irc.test", 6667), true, &f.conn_owners);
    assert_eq!(f.store.session("c"), Some(record.clone()));
    f.store.refresh_session("c", "alice", ("irc.test", 6667), false, &f.conn_owners);
    assert_eq!(f.store.session("c"), Some(record), "facts never loosen saved bouncer evidence");
}

#[tokio::test]
async fn restart_with_enabled_metadata_facts_republishes_updates_and_withdrawal() {
    use cryptirc::ipc::{IpcMessage, RegistrationFacts};
    let same = ReplayEvidence { first_backlog: Some(false), ..Default::default() };
    for ev in [Some(same), None] {
        let f = fixture();
        f.store.set_public_base(Some("https://chat.example".into()));
        f.give_avatar("alice", [200, 10, 10]).await;
        let id = f.add_conn("alice", "alice", "irc.test", 6667, &[]);
        let conn = f.connections.get(&id).unwrap().clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        {
            let mut c = conn.lock().await;
            *c.ipc_out.lock().await = Some(tx);
            c.cap_ls_done = false; // a fresh web, with no saved record
            assert!(!c.avx.meta2_on && f.store.session(&id).is_none());
            apply_registration_facts(&mut c, &RegistrationFacts {
                caps: vec![remote::META_CAP.into()], enabled_caps: vec![remote::META_CAP.into()],
                cap_ls_done: true, ..Default::default()
            });
            assert!(c.avx.meta2_on);
            c.avx.learn("bob", remote::Binding { url: "https://f.example/a.png".into(), userhost: String::new(), source: remote::Source::Meta, at: Instant::now() });
            let dropped = remote_after_attach(&mut c, ev);
            assert_eq!(dropped, ev.is_none());
            assert_eq!(c.avx.binding("bob").is_some(), ev.is_some());
            assert!(c.avx.meta2_on, "cleanup must retain the authoritative enabled state");
            recheck_meta_after_attach(&mut c, true, dropped).await;
            assert!(rx.try_recv().is_err(), "an enabled cap needs no new negotiation");
        }
        for change in 0..3 {
            if change == 1 { f.give_avatar("alice", [10, 200, 10]).await; }
            if change == 2 { f.store.set_share("alice", false).await.unwrap(); }
            let url = f.store.public_url("alice");
            assert_eq!(url.is_some(), change != 2);
            let expected = remote::meta_sync_line(url.as_deref());
            remote::republish(&f.auth, &f.store, &f.connections, &f.conn_owners, "alice").await;
            assert!(matches!(rx.try_recv().unwrap(), IpcMessage::RawSend { conn_id, line } if conn_id == id && line == expected));
            assert!(rx.try_recv().is_err());
        }
    }
}

#[tokio::test]
async fn restart_requests_offered_but_not_enabled_metadata_even_with_continuity() {
    use cryptirc::ipc::{IpcMessage, RegistrationFacts};
    let same = ReplayEvidence { first_backlog: Some(false), ..Default::default() };
    for ev in [Some(same), None] {
        for (offered, enabled, truncated, disabled, live, request) in [
            (true, false, false, false, true, true),
            (true, true, false, false, true, false),
            (true, true, true, false, true, false),
            (true, false, false, true, true, false),
            (true, false, false, false, false, false),
            (false, false, false, false, true, false),
        ] {
            let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            *c.ipc_out.lock().await = Some(tx);
            if disabled { c.cfg.disabled_caps.push(remote::META_CAP.into()); }
            c.connected = live;
            c.cap_ls_done = false; // fresh web process, no registration replay
            apply_registration_facts(&mut c, &RegistrationFacts {
                caps: if offered { vec![remote::META_CAP.into()] } else { vec![] },
                enabled_caps: if enabled { vec![remote::META_CAP.into()] } else { vec![] },
                cap_ls_done: true, truncated, ..Default::default()
            });
            request_registration_metadata(&mut c).await; // SessionSync must request now
            let dropped = remote_after_attach(&mut c, ev);
            recheck_meta_after_attach(&mut c, true, dropped).await;
            request_registration_metadata(&mut c).await; // repeated snapshot is inert
            assert_eq!(c.avx.meta2_on, enabled && !truncated);
            assert_eq!(c.avx.meta2_requested, request);
            if request {
                assert!(matches!(rx.try_recv().unwrap(), IpcMessage::RawSend { line, .. } if line == "CAP REQ :draft/metadata-2\r\n"));
                assert!(!c.avx.meta2_on, "publication still waits for the live ACK facts");
            }
            assert!(rx.try_recv().is_err());
        }
    }
}

#[tokio::test]
async fn no_facts_keeps_legacy_attach_metadata_recheck_rules() {
    use cryptirc::ipc::IpcMessage;
    let same = ReplayEvidence { first_backlog: Some(false), ..Default::default() };
    for ev in [Some(same), None] {
        for had_meta in [false, true] {
            let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            *c.ipc_out.lock().await = Some(tx);
            assert!(!c.daemon_registration);
            c.avx.meta2_on = had_meta;
            let dropped = remote_after_attach(&mut c, ev);
            recheck_meta_after_attach(&mut c, had_meta, dropped).await;
            assert_eq!(c.avx.meta2_on, had_meta && ev.is_some());
            assert_eq!(c.avx.meta2_requested, had_meta && ev.is_none());
            if had_meta && ev.is_none() {
                assert!(matches!(rx.try_recv().unwrap(), IpcMessage::RawSend { line, .. } if line == "CAP REQ :draft/metadata-2\r\n"));
            }
            assert!(rx.try_recv().is_err());
        }
    }
}

fn metadata_init_conn() -> (IrcConnection, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>) {
    let mut c = IrcConnection::for_test("c", "me", "irc.test", 6667);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    c.ipc_out = Arc::new(Mutex::new(Some(tx)));
    c.channels.insert("#room".into(), crate::irc::ChannelState {
        name: "#room".into(), topic: String::new(), names: vec![], key: None,
    });
    (c, rx)
}

fn metadata_snapshot(c: &mut IrcConnection, enabled: bool) {
    apply_registration_facts(c, &cryptirc::ipc::RegistrationFacts {
        session_epoch: 7,
        caps: vec![remote::META_CAP.into()],
        enabled_caps: if enabled { vec![remote::META_CAP.into()] } else { vec![] },
        cap_ls_done: true, ..Default::default()
    });
}

fn metadata_commands(rx: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>) -> Vec<String> {
    let mut lines = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            cryptirc::ipc::IpcMessage::RawSend { conn_id, line } => { assert_eq!(conn_id, "c"); lines.push(line); }
            other => panic!("unexpected metadata output: {other:?}"),
        }
    }
    lines
}

fn metadata_initialization(url: Option<&str>) -> Vec<String> {
    vec!["METADATA * SUB avatar\r\n".into(), remote::meta_sync_line(url), "METADATA #room SYNC\r\n".into()]
}

#[tokio::test]
async fn replaced_epoch_recovers_metadata_after_ipc_outage() {
    use cryptirc::{ipc::RegistrationFacts, ircproto::CaseMapping};
    for pending_001 in [false, true] {
        let (mut c, mut rx) = metadata_init_conn();
        metadata_snapshot(&mut c, true);
        c.avx.meta2_requested = true;
        assert!(remote::initialize_meta2(&mut c, None).await);
        assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
        c.behind_bouncer = true;
        c.avx.client_tag_deny = Some("*".into());
        c.avx.client_tag_deny_incomplete = true;
        c.who_pending.insert("#room".into());
        c.whois_seen.note("bob");
        c.seen_userhosts.note("bob", "u@old");
        c.avx.learn("bob", remote::Binding { url: "https://old.example/avatar.png".into(),
            userhost: "u@old".into(), source: remote::Source::Meta, at: Instant::now() });
        c.resync_busy = true;
        let generation = c.resync_gen;
        if pending_001 {
            // A live 001 just before the outage must not authorize adoption on
            // a later IPC link. Do not mutate the global link counter in tests.
            c.live_registration_link = Some(crate::ipc_client::current_link().wrapping_sub(1));
        }
        let replacement = RegistrationFacts { session_epoch: 8, caps: vec![remote::META_CAP.into()],
            isupport: vec!["CLIENTTAGDENY=other/tag".into()], ..Default::default() };
        assert!(crate::ipc_client::apply_session_registration(&mut c, Some(&replacement), "ascii"));
        assert_eq!(c.registration_epoch, 8);
        assert!(!c.connected && !c.registered);
        assert!(!c.cap_ls_done && !c.behind_bouncer);
        assert!(!c.avx.meta2_on && !c.avx.meta2_requested && !c.avx.meta2_initialized);
        assert!(c.avx.meta2_offered && c.avx.tags_allowed());
        assert_eq!(c.avx.client_tag_deny.as_deref(), Some("other/tag"));
        assert_eq!(c.avx.bindings_len(), 0);
        assert!(c.who_pending.is_empty() && c.whois_seen.fresh().next().is_none());
        assert!(c.seen_userhosts.get("bob").is_none());
        assert!(!c.resync_busy && c.resync_gen == generation.wrapping_add(1));
        assert_eq!(c.casemapping, CaseMapping::Ascii);
        // The rest of SessionSync adopts these flags before requesting metadata.
        c.connected = true;
        c.registered = true;
        request_registration_metadata(&mut c).await;
        let dropped = remote_after_attach(&mut c, None); // registration left the replay ring
        recheck_meta_after_attach(&mut c, true, dropped).await;
        assert!(!apply_registration_facts(&mut c, &replacement));
        request_registration_metadata(&mut c).await;
        assert_eq!(metadata_commands(&mut rx), vec!["CAP REQ :draft/metadata-2\r\n"]);
        assert!(!c.avx.meta2_on && !c.avx.meta2_initialized);
        assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
        assert!(remote::initialize_meta2(&mut c, None).await);
        assert!(!apply_registration_facts(&mut c, &replacement)); // coalesced pre-ACK facts
        assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
        assert!(!remote::initialize_meta2(&mut c, None).await);
        assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
    }
}

#[tokio::test]
async fn live_registration_adopts_coalesced_epoch_without_erasing_live_state() {
    use cryptirc::ipc::RegistrationFacts;
    for snapshot_first in [false, true] {
        for previous_epoch in [0, 6] {
            let (mut c, mut rx) = metadata_init_conn();
            c.registration_epoch = previous_epoch;
            let facts = RegistrationFacts { session_epoch: 7, ..Default::default() };
            if snapshot_first {
                apply_registration_facts(&mut c, &facts);
                c.connected = true;
                c.registered = true;
            }
            c.note_live_registration(); // the live 001 handler
            note_cap_line(&mut c, Some("irc.test"), "LS", false, remote::META_CAP, false);
            note_isupport_line(&mut c, &["me".into(), "CLIENTTAGDENY=*".into()]);
            remote::note_meta2_offer(&mut c, "NEW", remote::META_CAP, false).await;
            assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
            assert!(remote::initialize_meta2(&mut c, None).await);
            let generation = c.resync_gen;
            assert!(!apply_registration_facts(&mut c, &facts));
            assert_eq!(c.registration_epoch, 7);
            assert_eq!(c.resync_gen, generation);
            assert!(c.cap_ls_done && !c.avx.tags_allowed());
            assert!(c.avx.meta2_on && c.avx.meta2_offered && c.avx.meta2_requested && c.avx.meta2_initialized);
            remote_after_attach(&mut c, None);
            request_registration_metadata(&mut c).await;
            assert!(!remote::initialize_meta2(&mut c, None).await);
            let mut expected = vec!["CAP REQ :draft/metadata-2\r\n".to_string()];
            expected.extend(metadata_initialization(None));
            assert_eq!(metadata_commands(&mut rx), expected);
        }
    }
}

#[tokio::test]
async fn missing_epoch_preserves_legacy_monotonic_metadata_and_classification() {
    let (mut c, mut rx) = metadata_init_conn();
    metadata_snapshot(&mut c, true);
    assert!(remote::initialize_meta2(&mut c, None).await);
    c.behind_bouncer = true;
    c.avx.client_tag_deny = Some("*".into());
    assert!(!apply_registration_facts(&mut c, &cryptirc::ipc::RegistrationFacts::default()));
    remote_after_attach(&mut c, None);
    request_registration_metadata(&mut c).await;
    assert_eq!(c.registration_epoch, 7);
    assert!(c.behind_bouncer && !c.avx.tags_allowed());
    assert!(c.avx.meta2_on && c.avx.meta2_initialized);
    assert!(!remote::initialize_meta2(&mut c, None).await);
    assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
}

#[tokio::test]
async fn metadata_new_and_offering_snapshot_request_once_in_either_order() {
    for snapshot_first in [false, true] {
        let (mut c, mut rx) = metadata_init_conn();
        // Facts are present, but NEW's offering snapshot has not arrived yet.
        apply_registration_facts(&mut c, &cryptirc::ipc::RegistrationFacts::default());
        for snapshot in [snapshot_first, !snapshot_first] {
            if snapshot {
                metadata_snapshot(&mut c, false);
                request_registration_metadata(&mut c).await;
            } else {
                remote::note_meta2_offer(&mut c, "NEW", remote::META_CAP, false).await;
            }
            assert!(c.avx.meta2_offered && c.avx.meta2_requested);
        }
        // Attach cleanup and repeated offers/snapshots must preserve the request guard.
        remote_after_attach(&mut c, None);
        recheck_meta_after_attach(&mut c, true, true).await;
        remote::note_meta2_offer(&mut c, "NEW", remote::META_CAP, false).await;
        metadata_snapshot(&mut c, false);
        request_registration_metadata(&mut c).await;
        assert_eq!(metadata_commands(&mut rx), vec!["CAP REQ :draft/metadata-2\r\n"]);
    }
}

#[tokio::test]
async fn live_metadata_offers_keep_original_ls_new_and_replay_rules_with_any_facts() {
    for facts in [None, Some(false), Some(true)] {
        for sub in ["LS", "NEW"] {
            for (replayed, disabled, registered) in [
                (false, false, true), (true, false, true),
                (false, true, true), (false, false, false),
            ] {
                let (mut c, mut rx) = metadata_init_conn();
                if let Some(truncated) = facts {
                    apply_registration_facts(&mut c, &cryptirc::ipc::RegistrationFacts { truncated, ..Default::default() });
                }
                c.registered = registered;
                if disabled { c.cfg.disabled_caps.push(remote::META_CAP.into()); }
                remote::note_meta2_offer(&mut c, sub, "server-time draft/metadata-2=value", replayed).await;
                let offered = !replayed && !disabled;
                assert_eq!(c.avx.meta2_offered, offered);
                assert_eq!(c.avx.meta2_requested, offered && sub == "NEW" && registered);
                let immediate = metadata_commands(&mut rx);
                assert_eq!(immediate.len(), usize::from(c.avx.meta2_requested));
                if !replayed {
                    // The original 001 handler uses this guard after registration.
                    c.registered = true;
                    remote::request_meta2(&mut c).await;
                    let all: Vec<_> = immediate.into_iter().chain(metadata_commands(&mut rx)).collect();
                    let expected = if offered { vec!["CAP REQ :draft/metadata-2\r\n"] } else { vec![] };
                    assert_eq!(all, expected);
                }
            }
        }
    }
}

#[tokio::test]
async fn lagging_or_truncated_snapshot_never_clears_live_metadata_ack() {
    for truncated in [false, true] {
        let (mut c, mut rx) = metadata_init_conn();
        remote::note_meta2_offer(&mut c, "NEW", remote::META_CAP, false).await;
        assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
        assert!(remote::initialize_meta2(&mut c, None).await);
        apply_registration_facts(&mut c, &cryptirc::ipc::RegistrationFacts { truncated, ..Default::default() });
        assert!(c.avx.meta2_on && c.avx.meta2_offered && c.avx.meta2_requested && c.avx.meta2_initialized);
        request_registration_metadata(&mut c).await;
        assert!(!remote::initialize_meta2(&mut c, None).await);
        let mut expected = vec!["CAP REQ :draft/metadata-2\r\n".to_string()];
        expected.extend(metadata_initialization(None));
        assert_eq!(metadata_commands(&mut rx), expected);
    }
}

#[tokio::test]
async fn metadata_ack_and_snapshot_initialize_once_in_either_order() {
    let url = Some("https://chat.example/avatar.png");
    for (ack_first, attaching) in [(true, false), (false, false), (true, true), (false, true)] {
        let (mut c, mut rx) = metadata_init_conn();
        metadata_snapshot(&mut c, false);
        assert!(c.daemon_registration && !c.avx.meta2_on);
        // Exercise the same CAP evidence gate and command sender as dispatch_line,
        // interleaved with SessionSync's facts and initialization path.
        for ack in [ack_first, !ack_first] {
            if ack {
                assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
            } else {
                metadata_snapshot(&mut c, true);
            }
            // Live ACK always initializes, including while attach is draining.
            // Only the snapshot caller waits for the saved-subscription check.
            if ack || !attaching { remote::initialize_meta2(&mut c, url).await; }
        }
        assert!(c.avx.meta2_initialized);
        assert_eq!(metadata_commands(&mut rx), metadata_initialization(url));
        // A delayed non-enabling snapshot must not undo the live ACK or its init guard.
        metadata_snapshot(&mut c, false);
        assert!(c.avx.meta2_on && c.avx.meta2_initialized);
        if attaching {
            remote_after_attach(&mut c, None);
            assert!(!remote::sync_meta_after_attach(&mut c, url).await);
            assert_eq!(metadata_commands(&mut rx), vec![remote::meta_sync_line(url)]);
        }
        metadata_snapshot(&mut c, true); // periodic snapshots must be inert too
        assert!(!remote::initialize_meta2(&mut c, url).await);
        assert!(metadata_commands(&mut rx).is_empty());
    }
}

#[tokio::test]
async fn metadata_restart_keeps_proven_subscription_or_initializes_missing_one() {
    let same = ReplayEvidence { first_backlog: Some(false), ..Default::default() };
    let record = SessionRecord { owner: "alice".into(), host: "irc.test".into(), port: 6667, bouncer: false, meta2: true };
    // An enabled snapshot without a saved initialization record may be the ACK the old
    // web never handled. Even with continuity, that case needs SUB (and channel SYNC).
    for saved in [Some(&record), None] {
        for ev in [Some(same), None] {
            for url in [Some("https://chat.example/avatar.png"), None] {
                let (mut c, mut rx) = metadata_init_conn();
                metadata_snapshot(&mut c, true);
                // SessionSync defers during Attach until this continuity decision.
                remote_after_attach(&mut c, ev);
                restore_meta2_subscription(&mut c, saved, Some("alice"), ev);
                let subscribed = saved.is_some() && ev.is_some();
                assert_eq!(c.avx.meta2_initialized, subscribed);
                assert_eq!(remote::sync_meta_after_attach(&mut c, url).await, !subscribed);
                let expected = if subscribed { vec![remote::meta_sync_line(url)] } else { metadata_initialization(url) };
                assert_eq!(metadata_commands(&mut rx), expected);
                assert!(c.avx.meta2_initialized);
                // Original replay rules: ACK cannot enable; DEL disables without re-arming init.
                assert!(!remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, true));
                assert!(!remote::note_meta2_cap(&mut c, "DEL", remote::META_CAP, true));
                assert!(!c.avx.meta2_on && c.avx.meta2_initialized);
                assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
                metadata_snapshot(&mut c, true);
                assert!(!remote::initialize_meta2(&mut c, url).await);
                assert!(metadata_commands(&mut rx).is_empty());
            }
        }
    }
}

#[tokio::test]
async fn metadata_reconnect_and_live_del_rearm_initialization() {
    let (mut c, mut rx) = metadata_init_conn();
    for reset in 0..3 {
        match reset {
            0 => {}, // fresh session
            1 => c.avx.reset(), // Connecting/Reconnecting, re-registration, Drop and Dial
            _ => { remote::note_meta2_cap(&mut c, "DEL", remote::META_CAP, false); }
        }
        assert!(!c.avx.meta2_initialized);
        assert!(!remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, true));
        assert!(!remote::note_meta2_cap(&mut c, "ACK", "-draft/metadata-2", false));
        assert!(!remote::initialize_meta2(&mut c, None).await);
        assert!(metadata_commands(&mut rx).is_empty());
        metadata_snapshot(&mut c, true);
        assert!(remote::initialize_meta2(&mut c, None).await);
        assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
        assert!(!remote::initialize_meta2(&mut c, None).await);
        assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
    }
}

#[tokio::test]
async fn metadata_live_ack_ignores_incomplete_facts_but_init_waits_for_registration() {
    let (mut c, mut rx) = metadata_init_conn();
    apply_registration_facts(&mut c, &cryptirc::ipc::RegistrationFacts { truncated: true, ..Default::default() });
    assert!(!c.avx.meta2_on, "incomplete facts alone cannot enable metadata");
    assert!(remote::note_meta2_cap(&mut c, "ACK", remote::META_CAP, false));
    assert!(c.avx.meta2_on, "live ACK is independent of daemon facts");
    c.registered = false;
    assert!(!remote::initialize_meta2(&mut c, None).await);
    c.registered = true;
    c.connected = false;
    assert!(!remote::initialize_meta2(&mut c, None).await);
    assert!(metadata_commands(&mut rx).is_empty());
    c.connected = true;
    assert!(remote::initialize_meta2(&mut c, None).await);
    assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
}

#[tokio::test]
async fn metadata_withdrawal_invalidates_the_saved_subscription() {
    let f = fixture();
    f.conn_owners.insert("c".into(), "alice".into());
    f.store.ensure_session_meta2("c", "alice", ("irc.test", 6667), &f.conn_owners);
    f.store.set_session_meta2("c", false); // live DEL
    let record = f.store.session("c").unwrap();
    assert!(!record.meta2);
    let (mut c, mut rx) = metadata_init_conn();
    metadata_snapshot(&mut c, true);
    let same = ReplayEvidence { first_backlog: Some(false), ..Default::default() };
    restore_meta2_subscription(&mut c, Some(&record), Some("alice"), Some(same));
    assert!(remote::sync_meta_after_attach(&mut c, None).await);
    assert_eq!(metadata_commands(&mut rx), metadata_initialization(None));
}
