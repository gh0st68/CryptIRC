// CryptIRC Service Worker v12
// Handles: offline caching, push notifications, notification click actions

// v210: navigations are cached under ONE normalised key (no query string), so the
// v209 cache — which held a copy of index.html per notification-click / pop-out URL,
// incl. ?target=<nick>&from=<nick> DM metadata — is dropped on activate.
const CACHE = 'cryptirc-v210';
// The single cache key for the app shell. Every navigation (/cryptirc, /cryptirc/,
// /cryptirc/?conn=…&target=…, /cryptirc/?detached=1) serves the same index.html.
const NAV_KEY = '/cryptirc/';
// The app's link for a tap on a chat's notification (app.js reads these separate, individually
// encoded params at startup): ?conn=…&target=…[&ts=…][&from=…][&mid=…].
function tapUrl(data) {
  const u = new URL(NAV_KEY, self.location.origin);
  if (!data) return u.href;
  if (data.conn_id) u.searchParams.set('conn', data.conn_id);
  if (data.target) u.searchParams.set('target', data.target);
  if (data.ts) u.searchParams.set('ts', data.ts);
  if (data.from) u.searchParams.set('from', data.from);
  if (Number(data.msg_id) > 0) u.searchParams.set('mid', String(Number(data.msg_id)));
  return u.href;
}
// An iPhone or iPad (iOS 18.4 and later) opens a notification's own link (`navigate`) itself when
// it is tapped, whether the home-screen app was open, in the background or closed. Its
// notificationclick is not dependable there: it may not run at all with the app open, and its
// message to a resumed app or its focus() can be lost (WebKit 252544, 268797, 282935). Older iOS
// ignores the field (the click handler below still runs). Desktop browsers that know the field
// would open a new tab for every tap, so it is only set on these devices.
const IOS_TAP_LINK = /\b(iPhone|iPad|iPod)\b/.test((self.navigator && self.navigator.userAgent) || '');
// `on`: whether this device takes the link now (tapLinkOn).
// (The decision is kept with the alert, data.tapLink: shown again — without its text, on a lock —
// it keeps the one it was first shown with, and one an older version showed (no decision kept)
// gets none; a new alert is decided now.)
function withTapLink(options, on, reshow) {
  const d = options && options.data;
  if (d && typeof d.tapLink === 'boolean') on = d.tapLink;
  else if (reshow) on = false;
  if (d && (d.conn_id || d.target)) d.tapLink = !!on;
  if (on && d && (d.conn_id || d.target)) options.navigate = tapUrl(d);
  else if (options) delete options.navigate;
  return options;
}
// What the page reports (a "tap_link" message, kept in storage like the lock state so a worker
// started later still knows): `device` — an iOS home-screen app whose user agent does not say so
// (an iPad reporting a Mac); `hold` — work on the page a reload would lose and that the page
// cannot keep for it (a reply being written, lines set aside with Up, a window with unsaved work,
// a draft it could not store; the message box's text itself is kept across the reload, see
// app.js _keepDraftForTap). Opening the link reloads the app, so a notification posted while there
// is such work gets none and its tap goes the old way, which waits for the work (_afterCoverGone).
const TAP_LINK_KEY = '/cryptirc/__tap-link';
const tapMem = { device: null, hold: null };   // (null: nothing heard since this worker started)
async function tapLinkState() {
  if (tapMem.device != null && tapMem.hold != null) return { device: tapMem.device, hold: tapMem.hold };
  try {
    const rec = await newestRecord(await caches.open(DEVICE_LOCK_CACHE), TAP_LINK_KEY);
    const st = rec ? JSON.parse(rec.text) : {};
    return { device: tapMem.device != null ? tapMem.device : st.device === true, hold: tapMem.hold != null ? tapMem.hold : st.hold === true };
  } catch (err) { return { device: tapMem.device === true, hold: tapMem.hold === true }; }
}
// `clients`: the windows open now, when known. Work can only be lost while the app is open: with
// no app window (iOS ended it in the background), a hold reported earlier no longer counts.
// (With a hold, the windows are looked up again — the app may have opened since — and a failed
// lookup counts as open.)
async function tapLinkOn(clients) {
  const st = await withTimeout(tapLinkState(), 2000, { device: false, hold: true });
  if (!(IOS_TAP_LINK || st.device)) return false;
  if (!st.hold) return true;
  let now = clients;
  if (clients) now = await withTimeout(self.clients.matchAll({ type: 'window', includeUncontrolled: true }), 2000, null);
  const appOpen = !now || now.some(c => appClientUrl(c));
  return !appOpen;
}
function isAppPath(path) {
  return path === NAV_KEY || path === NAV_KEY.slice(0, -1);
}

function appClientUrl(client) {
  try {
    const url = new URL(client.url);
    if (url.origin === self.location.origin && isAppPath(url.pathname)) return url;
  } catch (_) {}
  return null;
}
// notif-intent cache: a fallback bridge that stores a single notification-click
// intent so the client can read it on startup if postMessage is lost. It stores
// only minimal opaque IDs (conn_id/target/from/ts) — no auth material (audit #75).
const NOTIF_INTENT_CACHE = 'cryptirc-notif-intent';
// DS-8-3: the page tells the worker while this device is locked (the per-device lock in
// app.js) or the vault is. A push that arrives meanwhile keeps its title but shows no message
// text, like the page's own notifications. Kept in the Cache API so a stopped worker still knows.
const DEVICE_LOCK_CACHE = 'cryptirc-device-lock';
const DEVICE_LOCK_KEY = '/cryptirc/__device-lock';
const VAULT_LOCK_KEY = '/cryptirc/__vault-lock';
const LOCKED_BODY = '\u{1F512} Unlock CryptIRC to read this message';
const ENCRYPTED_BODY_RE = /\u{1F512} Encrypted message$/u;
// Every wait is bounded: nothing may hold a push up (iOS cancels the subscription of a site whose
// pushes it does not show).
function withTimeout(p, ms, fallback) {
  return Promise.race([Promise.resolve(p).catch(() => fallback), new Promise(r => setTimeout(() => r(fallback), ms))]);
}
// What the page last told this worker, applied the moment it arrives (the stored copy follows; a
// worker started later reads that). null = nothing heard yet.
const mem = { locked: null, vault: null, mins: null };
function lockedInMemory() { return mem.locked === true || mem.vault === true || (mem.mins != null && mem.mins > 0); }
// Stored records carry a version (the time the page sent them): each is written on its own,
// none waits for another, and a read takes the newest. An older write that lands late, or one
// that stalls, can never undo a newer one.
// A write that fails or does not finish in time is a failure (its clean-up then runs).
function mustFinish(p, ms) {
  return Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('timed out')), ms))]);
}
// The newest version applied, per kind. A message older than that (another tab's, delivered
// late) is stale and dropped: it can never undo a newer one.
const seen = {};
// (An older page sends none: then the order they arrive in.)
function versionOf(v, type) { v = Number(v); return Number.isFinite(v) ? v : Math.max(Date.now(), (seen[type] || 0) + 1); }
async function newestRecord(c, base) {
  let best = null;
  for (const r of await c.keys()) {
    const path = new URL(r.url).pathname;
    if (!path.startsWith(base + '/')) continue;
    const v = Number(path.slice(base.length + 1));
    if (Number.isFinite(v) && (!best || v > best.v)) best = { v, path };
  }
  if (!best) return null;
  const res = await c.match(best.path);
  return res ? { v: best.v, text: await res.text() } : null;
}
async function writeRecord(base, v, text) {
  const c = await caches.open(DEVICE_LOCK_CACHE);
  await c.put(base + '/' + v, new Response(text));
  // (Older ones of this kind are no longer needed; best effort.)
  try {
    for (const r of await c.keys()) {
      const path = new URL(r.url).pathname;
      if (path.startsWith(base + '/') && Number(path.slice(base.length + 1)) < v) await c.delete(path);
    }
  } catch (err) {}
}
async function forgetActivity() {
  // (A lock that could not be stored: without an activity record the state reads "not known",
  // which shows no message text either.)
  try {
    const c = await caches.open(DEVICE_LOCK_CACHE);
    for (const r of await c.keys()) { const path = new URL(r.url).pathname; if (path.startsWith(DEVICE_ACTIVITY_KEY + '/')) await c.delete(path); }
  } catch (err) {}
}
async function storeFlag(key, on, v) {
  try {
    await mustFinish(writeRecord(key, v, on ? '1' : '0'), 4000);
    if (!on && key === DEVICE_LOCK_KEY) { const c = await caches.open(DEVICE_LOCK_CACHE); await c.delete(DEVICE_LOCK_KEY); }   // (an older version's flag)
  } catch (err) { if (on) await forgetActivity(); }
}
// Auto-lock is a timer in the page, which does not run while the app is closed or asleep: the
// page also leaves its last activity and the auto-lock minutes here.
const DEVICE_ACTIVITY_KEY = '/cryptirc/__device-activity';
async function setDeviceActivity(at, mins, v) {
  try {
    // (mins 0 = auto-lock off: kept too, so "nothing known yet" can be told apart.)
    if (Number.isFinite(at) && Number.isFinite(mins) && mins >= 0) await mustFinish(writeRecord(DEVICE_ACTIVITY_KEY, v, JSON.stringify({ at, mins })), 4000);
  } catch (err) { if (mins > 0) await forgetActivity(); }
}
// Whether a notification shows message text: marked when shown; ones from before this version
// carry no mark and are judged by their text. "Unlock CryptIRC…" and "Encrypted message" alerts
// show none (and stay: still unread).
function showsMessageText(n) {
  const d = n.data || {};
  if (typeof d.hasText === 'boolean') return d.hasText;
  const body = String(n.body || '');
  return body !== LOCKED_BODY && !ENCRYPTED_BODY_RE.test(body);
}
// Readable previews are swapped for the same alert without its text (quiet; still there to tap,
// still unread), not just taken off.
async function closeMessagePreviews() {
  try {
    const list = await withTimeout(self.registration.getNotifications(), 2000, []);
    for (const n of list || []) {
      if (!String(n.tag || '').startsWith('cryptirc:') || !showsMessageText(n)) continue;
      n.close();
      await withTimeout(self.registration.showNotification(n.title || 'CryptIRC', withTapLink({
        body: LOCKED_BODY, tag: n.tag, silent: true, renotify: false, data: { ...(n.data || {}), hasText: false },
      }, false, true)), 2000, undefined);
    }
  } catch (err) { /* non-fatal */ }
}
// A second look a little later: WebKit can ignore close() on a notification posted a moment ago.
function sweepAgainSoon() {
  return new Promise(r => setTimeout(r, 1500)).then(async () => {
    if (await withTimeout(deviceLocked(), 2000, true)) await closeMessagePreviews();
  });
}
// Locked (this device or the vault), auto-lock on, or not known not to be (the page has not
// reported yet, the store cannot be read): a push then shows no message text. With auto-lock on
// a preview is never shown: one posted before the auto-lock time would stay readable in
// Notification Center after it (the app is asleep then and cannot take it off).
async function deviceLocked() {
  if (lockedInMemory()) return true;
  try {
    const c = await caches.open(DEVICE_LOCK_CACHE);
    const lock = await newestRecord(c, DEVICE_LOCK_KEY);
    if (lock ? lock.text === '1' : !!(await c.match(DEVICE_LOCK_KEY))) return true;   // (no record yet: an older version's flag)
    const vault = await newestRecord(c, VAULT_LOCK_KEY);
    if (vault && vault.text === '1') return true;
    const rec = await newestRecord(c, DEVICE_ACTIVITY_KEY);
    let a = null; try { a = rec ? JSON.parse(rec.text) : null; } catch (err) {}
    if (!a || !Number.isFinite(a.at) || !Number.isFinite(a.mins)) return true;
    return a.mins > 0;
  } catch (err) { return true; }
}
// push-resub bridge: when the browser rotates the push subscription in the
// background (pushsubscriptionchange) with no app window open, the SW cannot reach
// the server (no auth token lives here). We stash the NEW subscription JSON here so
// the client re-registers it on its next startup — otherwise the server keeps the
// stale endpoint (410-pruned) and never learns the new one → push silently dies
// until a full re-enable. Holds the browser-issued subscription (endpoint +
// p256dh/auth push keys) — same material getSubscription() already exposes to any
// same-origin script, NOT the session token. Same-origin/per-profile like the push
// store itself, so no new exposure. Whitelisted in `activate` so a version bump
// doesn't drop a pending one; the client deletes it right after re-registering.
const PUSH_RESUB_CACHE = 'cryptirc-push-resub';
const STATIC = ['/cryptirc/manifest.json', '/cryptirc/icon.svg', '/cryptirc/icon-192.png', '/cryptirc/icon-512.png'];

// Only cache first-party, non-redirected, 200 responses. This rejects opaque
// (cross-origin/no-cors) and proxy-injected responses that could poison the
// cache (audit #74).
function isCacheable(res) {
  return res && res.ok && res.type === 'basic' && !res.redirected && res.status === 200;
}
// App scripts: needed for an offline launch to actually boot (audit #95). Served
// network-first with a cache fallback so online deploys always take effect immediately
// while a cached copy remains available offline.
const APP_SCRIPTS = ['/cryptirc/app.js', '/cryptirc/pq-mlkem.js', '/cryptirc/e2e.js', '/cryptirc/Sortable.min.js'];

// ─── Install ──────────────────────────────────────────────────────────────────
self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE)
      .then(async c => {
        await c.addAll(STATIC);
        // Precache app scripts so the PWA can boot offline (audit #95). Best-effort:
        // a single failing script must not abort the whole install.
        await Promise.all(APP_SCRIPTS.map(p => c.add(p).catch(() => {})));
      })
      .then(() => self.skipWaiting())
  );
});

// ─── Activate ─────────────────────────────────────────────────────────────────
self.addEventListener('activate', e => {
  // Whitelist of caches that survive a version bump. The notif-intent cache is
  // explicitly managed here so it is no longer an orphan that survives forever
  // outside version control (audit #75).
  const KEEP = [CACHE, NOTIF_INTENT_CACHE, PUSH_RESUB_CACHE, DEVICE_LOCK_CACHE];
  // r4 (codex-p3 LOW sw.js:62): CacheStorage belongs to the whole ORIGIN, not to this
  // worker's scope — another app on the same host (e.g. a PWA under /notes/) shares it.
  // Only CryptIRC's own caches are dropped: every cache any CryptIRC version created is
  // named 'cryptirc-…' (cryptirc-v4 … cryptirc-v210, -notif-intent, -push-resub).
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(
        keys.filter(k => typeof k === 'string' && k.startsWith('cryptirc-') && !KEEP.includes(k)).map(k => caches.delete(k))
      ))
      .then(() => pruneQueryEntries())
      .then(() => self.clients.claim())
      .then(() => withTimeout((async () => { if (await withTimeout(deviceLocked(), 2000, true)) await closeMessagePreviews(); })(), 4000, undefined))
  );
});

// Drop any cached entry whose URL carries a query string (navigation copies keyed
// on ?conn=…&target=…). Nothing current writes them; this is a belt-and-braces
// sweep so they can never accumulate again even without a CACHE bump.
async function pruneQueryEntries() {
  try {
    const c = await caches.open(CACHE);
    const reqs = await c.keys();
    await Promise.all(reqs.filter(r => { try { return new URL(r.url).search !== ''; } catch { return false; } })
      .map(r => c.delete(r)));
  } catch (err) { /* non-fatal */ }
}

// Allow the app to clear the notif-intent bridge on logout (audit #75), and sweep
// any query-string navigation copies while at it.
self.addEventListener('message', e => {
  // The page's tap-link state (see TAP_LINK_KEY): the newest report counts.
  if (e.data && e.data.type === 'tap_link') {
    const v = versionOf(e.data.v, 'tap_link');
    if (seen.tap_link != null && v <= seen.tap_link) return;   // stale
    seen.tap_link = v;
    tapMem.device = e.data.device === true; tapMem.hold = e.data.hold === true;
    e.waitUntil(mustFinish(writeRecord(TAP_LINK_KEY, v, JSON.stringify({ device: tapMem.device, hold: tapMem.hold })), 4000).catch(() => {}));
    return;
  }
  if (e.data && e.data.type === 'clear_notif_intent') {
    e.waitUntil(Promise.all([caches.delete(NOTIF_INTENT_CACHE), pruneQueryEntries()]));
  }
  // A lock counts the moment it arrives (a push being shown checks it again just before posting);
  // readable previews go now and again a little later.
  // A tightening (a lock, auto-lock on) counts at once; a loosening (unlock, auto-lock off) only
  // once it is known to be the newest, here and in storage.
  const kinds = { device_lock: DEVICE_LOCK_KEY, vault_lock: VAULT_LOCK_KEY, device_activity: DEVICE_ACTIVITY_KEY };
  const type = e.data && e.data.type;
  if (kinds[type]) {
    const v = versionOf(e.data.v, type);
    const mins = Number(e.data.mins);
    const tight = type === 'device_activity' ? mins > 0 : e.data.locked === true;
    // (A tightening always counts, even with an older or equal version, e.g. two tabs at the
    // same moment: at worst no text until the next report. A loosening must be the newest.)
    if (!tight && seen[type] != null && v <= seen[type]) return;   // stale
    seen[type] = Math.max(seen[type] || 0, v);
    const apply = () => {
      if (type === 'device_lock') mem.locked = e.data.locked === true;
      else if (type === 'vault_lock') mem.vault = e.data.locked === true;
      else if (Number.isFinite(mins) && mins >= 0) mem.mins = mins;
    };
    const store = ver => type === 'device_activity'
      ? setDeviceActivity(Number(e.data.at), mins, ver)
      : storeFlag(kinds[type], e.data.locked === true, ver);
    if (tight) {
      apply();
      // Stored under a version at least as new as anything stored or seen, so a restarted worker
      // still reads it; only a newer loosening the page sends later can clear it.
      e.waitUntil(Promise.all([(async () => {
        let ver = Math.max(v, seen[type] || 0);
        try {
          const c = await caches.open(DEVICE_LOCK_CACHE);
          const rec = await withTimeout(newestRecord(c, kinds[type]), 2000, null);
          if (rec && rec.v >= ver) ver = rec.v + 1;
        } catch (err) {}
        seen[type] = Math.max(seen[type] || 0, ver);
        await store(ver);
      })(), closeMessagePreviews()]).then(() => sweepAgainSoon()));
    } else {
      e.waitUntil((async () => {
        try {
          const c = await caches.open(DEVICE_LOCK_CACHE);
          const rec = await withTimeout(newestRecord(c, kinds[type]), 2000, null);
          if (rec && v <= rec.v) return;   // stale against what is stored (a worker started since)
        } catch (err) {}
        if (seen[type] !== v) return;      // a newer message (or a tightening) came in meanwhile
        apply();
        await store(v);
      })());
    }
  }
});

// ─── Fetch (network-first for HTML, cache-first for static assets) ───────────
self.addEventListener('fetch', e => {
  // r6 (agy-flash sw.js:97): only GETs of the app's own page, scripts and cached static
  // files are handled here. Everything else (POST/PUT/DELETE, API routes, previews, pastes,
  // admin calls, other origins) goes straight to the network as if there were no service
  // worker — it used to be proxied, and on a network failure it got a synthetic
  // "503 Offline" text reply (callers expecting JSON then failed on parsing) instead of the
  // network error they handle. Nothing dynamic was ever cached.
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return;
  // X preview responses and signed media are viewer-specific. Keep this
  // exclusion even if more cacheable paths are added below.
  if (url.pathname === '/cryptirc/tweet' || url.pathname.startsWith('/cryptirc/tweet/')) return;
  const shell = isAppPath(url.pathname);
  const staticAsset = STATIC.includes(url.pathname);
  if (!shell && !staticAsset && !APP_SCRIPTS.includes(url.pathname)) return;

  // The shell key omits navigation parameters, which can contain DM metadata.
  const key = shell ? NAV_KEY : e.request;
  const network = fetch(e.request);
  e.waitUntil(network.then(async response => {
    if (!isCacheable(response)) return;
    const copy = response.clone();
    const cache = await caches.open(CACHE);
    await cache.put(key, copy);
  }).catch(() => {}));

  const cached = async () => {
    try {
      return (await caches.match(key)) ||
        (shell ? await caches.match(e.request, { ignoreSearch: true }) : undefined);
    } catch (_) {}
  };
  // The shell and scripts check the network first. Icons and the manifest can
  // use the cached copy immediately while the network refresh runs above.
  const response = staticAsset
    ? cached().then(copy => copy || network.catch(offlineResponse))
    : network.catch(async () => (await cached()) || offlineResponse());
  e.respondWith(response);
});

// Synthesized response for the network-first paths when there is nothing cached,
// so respondWith never resolves to undefined (which renders a blank doc offline).
function offlineResponse() {
  return new Response('Offline', {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/plain' },
  });
}

// ─── Push notification received ───────────────────────────────────────────────
self.addEventListener('push', e => {
  if (!e.data) return;

  let payload;
  try {
    payload = e.data.json() ?? {};
  } catch {
    payload = { title: 'CryptIRC', body: e.data.text() };
  }

  // The push payload is attacker-influenceable, so clamp the visible strings and
  // do NOT honour an attacker-chosen tag. Clamp title<=100 / body<=300 chars and
  // derive a stable, deterministic tag from conn_id+target so a flood of messages
  // for the same conversation coalesces into one notification instead of stacking
  // up an unbounded pile (audit #76).
  const clamp = (v, n) => String(v == null ? '' : v).slice(0, n);

  const conn_id = clamp(payload.conn_id, 200);
  const target  = clamp(payload.target,  200);

  const title   = clamp(payload.title || 'CryptIRC', 100);
  // (A push for no chat, e.g. Monitor "x is online": one per message, not all sharing one tag
  // and replacing each other.)
  const tag     = (conn_id || target) ? 'cryptirc:' + conn_id + ':' + target : 'cryptirc-note:' + clamp(payload.body || title, 80);
  const options = {
    body:              clamp(payload.body, 300),
    icon:              '/cryptirc/icon-192.png',
    badge:             '/cryptirc/icon-192.png',
    tag:               tag,
    // renotify so a new message in an already-notified conversation still alerts,
    // but requireInteraction is off so coalesced floods auto-dismiss and don't
    // pin a permanent banner (audit #76).
    renotify:          true,
    vibrate:           [150, 50, 150],
    silent:            false,
    requireInteraction: false,
    data: {
      conn_id: conn_id,
      target:  target,
      from:    clamp(payload.from, 200),
      ts:      payload.ts      || 0,
      msg_id:  Number(payload.msg_id) || 0,   // (the line's id: a tap finds exactly that line)
      url:     self.location.origin + '/cryptirc/',
    },
    actions: [
      { action: 'open',    title: 'Open' },
      { action: 'dismiss', title: 'Dismiss' },
    ],
  };

  const chat = !!(conn_id || target);
  // (The server says whether it is an end-to-end encrypted message; its text is not the test.)
  const encrypted = typeof payload.encrypted === 'boolean' ? payload.encrypted : ENCRYPTED_BODY_RE.test(options.body);
  e.waitUntil((async () => {
    const [clients, storedLocked] = await Promise.all([
      withTimeout(self.clients.matchAll({ type: 'window', includeUncontrolled: true }), 2000, []),
      withTimeout(deviceLocked(), 2000, true),
    ]);
    // Every push is shown: iOS can cancel the subscription of a site whose pushes it receives
    // without a notification. With the app focused it is quiet (no sound, no re-alert) and the
    // page takes it off at once when it is for the chat on screen.
    const focused = clients.some(c => appClientUrl(c) && c.visibilityState === 'visible' && c.focused);
    if (focused) { options.silent = true; options.renotify = false; delete options.vibrate; }   // (Chromium refuses silent with vibrate)
    // DS-8-3: a chat's text only while unlocked (Monitor and test pushes keep theirs). Decided
    // right before posting, so a lock that came in meanwhile counts.
    // (The server sends no text while the vault is locked on request: payload.locked.)
    const locked = chat && (storedLocked || lockedInMemory() || payload.locked === true);
    if (locked) options.body = LOCKED_BODY;
    options.data.hasText = chat && !locked && !encrypted;
    // The same alert without its text (a lock came in, or the first try failed or stalled).
    // (quiet: a replacement of an alert already up makes no second sound. Text only, no icon:
    // nothing to load that could hold it up; bounded too.)
    const plain = (quiet, ownTag) => withTimeout(self.registration.showNotification(chat ? title : 'CryptIRC', withTapLink({
      body: chat ? LOCKED_BODY : 'New notification', tag: ownTag || tag,
      silent: !!(quiet || options.silent), renotify: false, data: { ...options.data, hasText: false },
    }, linkOn)), 4000, undefined);
    // A newer alert for this chat already up (a later push that was quicker): left alone.
    const newerUp = async () => {
      const now = await withTimeout(self.registration.getNotifications({ tag }), 2000, []);
      return (now || []).some(n => Number((n.data || {}).ts) > Number(options.data.ts));
    };
    // An older push that comes late does not replace a newer alert for the chat: its own tag.
    if (chat && await newerUp()) options.tag = tag + ':' + options.data.ts;
    // (The link is decided right before posting: a report of work that came in meanwhile counts.)
    const linkOn = await tapLinkOn(clients);
    // A lock that came in while the browser listed its notifications (or the link state was read)
    // counts too: the first notification carries no text then either. Nothing is awaited after this.
    if (chat && !locked && lockedInMemory()) { options.body = LOCKED_BODY; options.data.hasText = false; }
    let posted = false;
    const first = self.registration.showNotification(title, withTapLink(options, linkOn)).then(() => { posted = true; }, () => {});
    await withTimeout(first, 4000, undefined);
    // Never nothing: a plain alert when the browser refused it or has not shown it in time.
    // (A newer alert for this chat already up: the backup gets a tag of its own instead of
    // replacing it, so this push still shows something.)
    if (!posted) await plain(false, chat && await newerUp() ? tag + ':' + options.data.ts : null);
    // An open page watches for a tap on it for a while: on an iPhone the tap's message to an
    // open page can get lost (see notificationclick).
    for (const c of clients) { try { if (appClientUrl(c)) c.postMessage({ type: 'notification_shown' }); } catch (_) {} }
    if (options.data.hasText && (lockedInMemory() || !posted)) {
      // A lock that came in while it was being posted (or a late first try): the alert stays,
      // without its text, unless a newer one for that chat has replaced it.
      if (lockedInMemory() && !(await newerUp())) await plain(true);
      if (lockedInMemory()) { await closeMessagePreviews(); await sweepAgainSoon(); }
    } else if (locked) {
      // Readable previews still showing (an older version's, or from before the lock) go too.
      await closeMessagePreviews();
    }
    // A first try that finishes late (after the plain alert went up) replaces it with the text:
    // if a lock came in by then, the text goes again.
    if (!posted) await withTimeout(first.then(async () => {
      if (posted && options.data.hasText && lockedInMemory()) { if (!(await newerUp())) await plain(true); await closeMessagePreviews(); }
    }), 20000, undefined);
  })());
});

// ─── Notification click ───────────────────────────────────────────────────────
self.addEventListener('notificationclick', e => {
  e.notification.close();

  if (e.action === 'dismiss') return;

  const data    = e.notification.data || {};
  // Only ever open our own app URL. Notifications shown without data.url (e.g. the
  // diagnostic SW test) used to open '/cryptirc/undefined'.
  // conn_id and target go as SEPARATE, individually URL-encoded query params, never '/'-joined
  // (a '/' inside either could shift the boundary between them, audit #77): see tapUrl.
  const openUrl = new URL(tapUrl(data));

  // `t` tags this click: the page deletes the cache-bridge entry carrying the same
  // `t` once the postMessage arrives (extra field — older pages ignore it).
  const clickT = Date.now();
  const payload = {
    type:    'notification_click',
    conn_id: data.conn_id,
    target:  data.target,
    ts:      data.ts,
    from:    data.from,
    msg_id:  Number(data.msg_id) || 0,
    t:       clickT,
  };

  e.waitUntil((async () => {
    // Write intent to Cache API as a fallback bridge — client reads this on
    // startup in case postMessage is lost (iOS PWA wake races, etc.)
    try {
      const cache = await caches.open(NOTIF_INTENT_CACHE);
      const body = JSON.stringify({ ...payload, t: clickT });
      // One record per tap (its own key): a newer tap never overwrites one the page is reading.
      await cache.put('/__notif_click__/' + clickT, new Response(body, {
        headers: { 'Content-Type': 'application/json' },
      }));
    } catch (err) { /* non-fatal */ }

    const clientsList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    // Prefer a focused, then a visible, main window. A ?detached=1 pop-out is a
    // single-conversation view and must not be navigated by a notification click,
    // so it is skipped (a main window is opened instead if none exists).
    const rank = c => (c.focused ? 0 : 2) + (c.visibilityState === 'visible' ? 0 : 1);
    clientsList.sort((a, b) => rank(a) - rank(b));

    // Try to focus an existing same-origin client. Compare parsed origins rather
    // than startsWith(origin), which could match a malicious lookalike origin
    // (e.g. https://evil.example.com.attacker.test) (audit #135).
    // A second way to the open page (an iPhone can drop the postMessage to a page that was
    // already open); the page follows one tap once (same `t`).
    try { const bc = new BroadcastChannel('cryptirc-notif'); bc.postMessage(payload); bc.close(); } catch (err) {}
    // The tap goes to the window that actually came to the front (a window that could not be
    // focused gets nothing, so one tap never moves two windows).
    for (const client of clientsList) {
      const url = appClientUrl(client);
      if (url && url.searchParams.get('detached') !== '1') {
        let shown = client;
        if ('focus' in client) {
          try { const f = await client.focus(); if (f && typeof f.postMessage === 'function') shown = f; } catch (err) { continue; }
        }
        try { shown.postMessage(payload); } catch (err) {}
        return shown;
      }
    }
    // No existing client — open a new window at the URL with nav params
    if (self.clients.openWindow) {
      try { return await self.clients.openWindow(openUrl.href); } catch (err) {}
    }
  })());
});

// ─── Push subscription change (browser revoked permission) ───────────────────
self.addEventListener('pushsubscriptionchange', e => {
  // Re-subscribe and update the server
  e.waitUntil(
    self.registration.pushManager.subscribe({
      userVisibleOnly:      true,
      applicationServerKey: e.oldSubscription
        ? e.oldSubscription.options.applicationServerKey
        : null,
    }).then(async sub => {
      // Stash the new subscription in the resub bridge FIRST, so it survives even if
      // no window is open to receive the postMessage below. The client drains this on
      // its next startup and re-registers with the server (audit #2: rotation gap).
      try {
        const c = await caches.open(PUSH_RESUB_CACHE);
        await c.put('/__push_resub__', new Response(JSON.stringify(sub.toJSON()), {
          headers: { 'Content-Type': 'application/json' },
        }));
      } catch (err) { /* non-fatal — postMessage path below still covers open clients */ }
      // Notify any open client app to re-register immediately (fast path).
      return self.clients.matchAll().then(clients => {
        clients.forEach(c => c.postMessage({
          type: 'push_resubscribe',
          subscription: sub.toJSON(),
        }));
      });
    }).catch(err => {
      // Re-subscribe failed (e.g. permission revoked). Don't swallow it silently —
      // tell the clients so the app can surface the lost-push state and prompt the
      // user to re-enable notifications (audit #136).
      return self.clients.matchAll().then(clients => {
        clients.forEach(c => c.postMessage({
          type: 'push_resubscribe_failed',
          error: String(err && err.message ? err.message : err),
        }));
      }).catch(() => {});
    })
  );
});
