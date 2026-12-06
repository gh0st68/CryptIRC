// CryptIRC Service Worker v12
// Handles: offline caching, push notifications, notification click actions

// v210: navigations are cached under ONE normalised key (no query string), so the
// v209 cache — which held a copy of index.html per notification-click / pop-out URL,
// incl. ?target=<nick>&from=<nick> DM metadata — is dropped on activate.
const CACHE = 'cryptirc-v210';
// The single cache key for the app shell. Every navigation (/cryptirc, /cryptirc/,
// /cryptirc/?conn=…&target=…, /cryptirc/?detached=1) serves the same index.html.
const NAV_KEY = '/cryptirc/';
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
// app.js). A push that arrives meanwhile keeps its title but shows no message text, like
// the page's own notifications. Kept in the Cache API so a stopped worker still knows.
const DEVICE_LOCK_CACHE = 'cryptirc-device-lock';
const DEVICE_LOCK_KEY = '/cryptirc/__device-lock';
const LOCKED_BODY = '\u{1F512} Unlock CryptIRC to read this message';
async function setDeviceLocked(locked) {
  try {
    if (locked) {
      const c = await caches.open(DEVICE_LOCK_CACHE);
      await c.put(DEVICE_LOCK_KEY, new Response('1'));
    } else {
      await caches.delete(DEVICE_LOCK_CACHE);
    }
  } catch (err) { /* non-fatal */ }
}
async function deviceLocked() {
  try {
    const c = await caches.open(DEVICE_LOCK_CACHE);
    return !!(await c.match(DEVICE_LOCK_KEY));
  } catch (err) { return false; }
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
  if (e.data && e.data.type === 'clear_notif_intent') {
    e.waitUntil(Promise.all([caches.delete(NOTIF_INTENT_CACHE), pruneQueryEntries()]));
  }
  if (e.data && e.data.type === 'device_lock') {
    e.waitUntil(setDeviceLocked(e.data.locked === true));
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
  const tag     = 'cryptirc:' + conn_id + ':' + target;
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
      url:     self.location.origin + '/cryptirc/',
    },
    actions: [
      { action: 'open',    title: 'Open' },
      { action: 'dismiss', title: 'Dismiss' },
    ],
  };

  e.waitUntil(
    // Only show notification if no client window is focused
    Promise.all([
      self.clients.matchAll({ type: 'window', includeUncontrolled: true }),
      deviceLocked(),
    ]).then(([clients, locked]) => {
      const focused = clients.some(c => appClientUrl(c) && c.visibilityState === 'visible' && c.focused);
      if (!focused) {
        if (locked) options.body = LOCKED_BODY;   // DS-8-3
        return self.registration.showNotification(title, options);
      }
    })
  );
});

// ─── Notification click ───────────────────────────────────────────────────────
self.addEventListener('notificationclick', e => {
  e.notification.close();

  if (e.action === 'dismiss') return;

  const data    = e.notification.data || {};
  // Only ever open our own app URL. Notifications shown without data.url (e.g. the
  // diagnostic SW test) used to open '/cryptirc/undefined'.
  const openUrl = new URL(NAV_KEY, self.location.origin);
  // Build the open URL by passing conn_id and target as SEPARATE, individually
  // URL-encoded query params instead of '/'-joining them. Joining was unsafe: a
  // '/' inside conn_id or target could shift the boundary between the two fields
  // (audit #77). app.js must read these distinct params.
  //
  // notificationclick query-param format (app.js must match):
  //   ?conn=<encodeURIComponent(conn_id)>&target=<encodeURIComponent(target)>
  //    [&ts=<ts>][&from=<encodeURIComponent(from)>]
  if (data.conn_id) openUrl.searchParams.set('conn', data.conn_id);
  if (data.target) openUrl.searchParams.set('target', data.target);
  if (data.ts) openUrl.searchParams.set('ts', data.ts);
  if (data.from) openUrl.searchParams.set('from', data.from);

  // `t` tags this click: the page deletes the cache-bridge entry carrying the same
  // `t` once the postMessage arrives (extra field — older pages ignore it).
  const clickT = Date.now();
  const payload = {
    type:    'notification_click',
    conn_id: data.conn_id,
    target:  data.target,
    ts:      data.ts,
    from:    data.from,
    t:       clickT,
  };

  e.waitUntil((async () => {
    // Write intent to Cache API as a fallback bridge — client reads this on
    // startup in case postMessage is lost (iOS PWA wake races, etc.)
    try {
      const cache = await caches.open(NOTIF_INTENT_CACHE);
      const body = JSON.stringify({ ...payload, t: clickT });
      await cache.put('/__notif_click__', new Response(body, {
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
    for (const client of clientsList) {
      const url = appClientUrl(client);
      if (url && url.searchParams.get('detached') !== '1') {
        try { client.postMessage(payload); } catch (err) {}
        if ('focus' in client) {
          try { return await client.focus(); } catch (err) {}
        }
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
