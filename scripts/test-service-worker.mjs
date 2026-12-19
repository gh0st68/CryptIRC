import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import vm from 'node:vm';

const source = await readFile(new URL('../static/sw.js', import.meta.url), 'utf8');
const origin = 'https://local.test';

function worker(prefix, { fetch, put, windows = [], cacheStorage, ua = 'Mozilla/5.0 (X11; Linux x86_64)', tray = false, listDelay = 0 } = {}) {
  const handlers = new Map();
  const shown = [];
  const opened = [];
  const cache = { put: put || (async () => {}), match: async () => null };
  const response = new Response('fresh');
  Object.defineProperty(response, 'type', { value: 'basic' });
  vm.runInNewContext(source.replaceAll('/cryptirc', prefix), {
    self: {
      location: { origin },
      addEventListener: (name, handler) => handlers.set(name, handler),
      clients: { matchAll: async () => [...windows], openWindow: async url => opened.push(url) },
      registration: {
        showNotification: async (title, options) => shown.push({ title, options }),
        // tray: what is up now (the newest per tag), as the browser lists it.
        getNotifications: async () => {
          if (listDelay) await new Promise(r => setTimeout(r, listDelay));
          if (!tray) return [];
          const up = new Map();
          for (const n of shown) up.set(n.options.tag, n);
          return [...up.values()].map(n => ({ title: n.title, body: n.options.body, tag: n.options.tag, data: n.options.data, close() {} }));
        },
      },
      navigator: { userAgent: ua },
    },
    fetch: fetch || (async () => response),
    caches: cacheStorage || { open: async () => cache, match: async () => null },
    URL, Response,
    // (Timers the worker's bounded waits use; unref'd so a test never waits on them.)
    setTimeout: (f, ms) => { const t = setTimeout(f, ms); t.unref?.(); return t; }, clearTimeout,
  });
  function dispatch(name, fields) {
    const work = [];
    let response;
    handlers.get(name)({
      ...fields,
      waitUntil: promise => work.push(promise),
      respondWith: promise => { response = promise; },
    });
    return { work, response };
  }
  return { dispatch, shown, opened };
}

test('network-first app routes ignore a different origin with the same path', () => {
  const { dispatch } = worker('/cryptirc');
  for (const path of ['/cryptirc/', '/cryptirc/app.js']) {
    const { response } = dispatch('fetch', { request: { url: 'https://other.test' + path, method: 'GET' } });
    assert.equal(response, undefined, path);
  }
});

test('fetch events keep shell and static cache writes alive', async () => {
  for (const path of ['/cryptirc/?detached=1', '/cryptirc/app.js', '/cryptirc/icon.svg']) {
    let resolveWrite;
    const write = new Promise(resolve => { resolveWrite = resolve; });
    let key;
    const { dispatch } = worker('/cryptirc', { put: async request => { key = request; await write; } });
    const { response, work } = dispatch('fetch', { request: { url: origin + path, method: 'GET' } });
    assert.equal(await (await response).text(), 'fresh');
    try {
      assert.equal(work.length, 1, path);
      let finished = false;
      const complete = Promise.all(work).then(() => { finished = true; });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(finished, false);
      assert.equal(typeof key === 'string' ? key : new URL(key.url).pathname, path.split('?')[0]);
      resolveWrite();
      await complete;
    } finally { resolveWrite(); }
  }
});

test('a failed cache write still serves the online response', async () => {
  const { dispatch } = worker('/cryptirc', { put: async () => { throw Error('storage unavailable'); } });
  const { response, work } = dispatch('fetch', { request: { url: origin + '/cryptirc/', method: 'GET' } });
  assert.equal(work.length, 1);
  assert.equal(await (await response).text(), 'fresh');
  await Promise.all(work);
});

test('root and nested installs only focus the app shell for notification clicks', async () => {
  for (const prefix of ['', '/nested/prefix']) {
    let messages = 0;
    const windows = [{
      url: origin + prefix + '/paste/example', visibilityState: 'visible', focused: true,
      postMessage: () => { messages++; }, focus: async () => {},
    }];
    const { dispatch, shown, opened } = worker(prefix, { windows });
    const data = { conn_id: 'network/one', target: 'Alex/name' };
    await Promise.all(dispatch('push', { data: { json: () => data } }).work);
    assert.equal(shown.length, 1);
    await Promise.all(dispatch('notificationclick', {
      action: 'open', notification: { data: { ...data, url: windows[0].url }, close() {} },
    }).work);
    assert.equal(messages, 0);
    const url = new URL(opened[0]);
    assert.equal(url.pathname, prefix + '/');
    assert.equal(url.searchParams.get('conn'), 'network/one');
    assert.equal(url.searchParams.get('target'), 'Alex/name');
  }
});

test('push accepts a JSON null payload and clicks tolerate clipped Unicode', async () => {
  const { dispatch, shown, opened } = worker('/cryptirc');
  await Promise.all(dispatch('push', { data: { json: () => null } }).work);
  assert.equal(shown[0].title, 'CryptIRC');
  const from = 'a'.repeat(199) + '😀';
  await Promise.all(dispatch('push', { data: { json: () => ({ from }) } }).work);
  await Promise.all(dispatch('notificationclick', {
    action: 'open', notification: { data: shown[1].options.data, close() {} },
  }).work);
  assert.match(new URL(opened[0]).searchParams.get('from'), /^a{199}(?:\uFFFD)?$/u);
});

test('a push while the device is locked keeps the title but not the message (DS-8-3)', async () => {
  const stores = new Map();
  const cacheStorage = {
    open: async name => {
      if (!stores.has(name)) stores.set(name, new Map());
      const m = stores.get(name);
      return { put: async (k, v) => { m.set(String(k), v); }, match: async k => m.get(String(k)), keys: async () => [...m.keys()].map(k => ({ url: new URL(k, origin).href })) };
    },
    delete: async name => stores.delete(name),
    keys: async () => [...stores.keys()],
    match: async () => undefined,
  };
  const { dispatch, shown } = worker('/cryptirc', { cacheStorage });
  const data = { title: 'CryptIRC \u2014 DM from bob', body: '<bob> my bank PIN is 4321', conn_id: 'n1', target: 'bob', from: 'bob' };
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: true } }).work);
  await Promise.all(dispatch('push', { data: { json: () => data } }).work);
  assert.equal(shown[0].title, data.title);
  assert.ok(!shown[0].options.body.includes('4321'), 'no message text while locked');
  assert.match(shown[0].options.body, /Unlock CryptIRC to read this message/);
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: false } }).work);
  // (the app also reports recent use; with no record of it the worker keeps hiding the text on purpose)
  await Promise.all(dispatch('message', { data: { type: 'device_activity', at: Date.now(), mins: 0 } }).work);
  await Promise.all(dispatch('push', { data: { json: () => data } }).work);
  assert.equal(shown[1].options.body, data.body, 'the full text again after unlock');
});

// iOS 18.4+ opens a notification's own link (`navigate`) when it is tapped: on an iPhone or iPad
// every chat notification carries the app's link for its chat and line; desktop browsers (which
// would open a new tab per tap) and notifications for no chat get none.
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1';
test('on an iPhone a chat notification carries its tap link; elsewhere none', async () => {
  for (const prefix of ['/cryptirc', '/nested/prefix']) {
    const { dispatch, shown } = worker(prefix, { ua: IPHONE });
    const data = { title: 'CryptIRC \u2014 #general (Net)', body: '<eve> gh0st: hi', conn_id: 'net/1', target: '#general', from: 'eve', ts: 1765950000, msg_id: 4242 };
    await Promise.all(dispatch('push', { data: { json: () => data } }).work);
    const link = new URL(shown[0].options.navigate);
    assert.equal(link.origin, origin);
    assert.equal(link.pathname, prefix + '/');
    assert.deepEqual(Object.fromEntries(link.searchParams), { conn: 'net/1', target: '#general', ts: '1765950000', from: 'eve', mid: '4242' });
    // (a push for no chat: none)
    await Promise.all(dispatch('push', { data: { json: () => ({ title: 'CryptIRC', body: 'x is online' }) } }).work);
    assert.equal(shown[1].options.navigate, undefined);
  }
  for (const ua of ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15',
                    'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36']) {
    const { dispatch, shown } = worker('/cryptirc', { ua });
    await Promise.all(dispatch('push', { data: { json: () => ({ conn_id: 'n1', target: 'bob', from: 'bob', ts: 5 }) } }).work);
    assert.equal(shown[0].options.navigate, undefined, ua);
  }
});

test('on an iPhone a locked push keeps its tap link (no text, still opens its chat)', async () => {
  const stores = new Map();
  const cacheStorage = {
    open: async name => {
      if (!stores.has(name)) stores.set(name, new Map());
      const m = stores.get(name);
      return { put: async (k, v) => { m.set(String(k), v); }, match: async k => m.get(String(k)), keys: async () => [] };
    },
    delete: async name => stores.delete(name), keys: async () => [...stores.keys()], match: async () => undefined,
  };
  const { dispatch, shown } = worker('/cryptirc', { cacheStorage, ua: IPHONE });
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: true } }).work);
  await Promise.all(dispatch('push', { data: { json: () => ({ title: 'CryptIRC \u2014 DM from bob', body: '<bob> secret', conn_id: 'n1', target: 'bob', from: 'bob', ts: 7, msg_id: 9 }) } }).work);
  assert.match(shown[0].options.body, /Unlock CryptIRC/);
  assert.deepEqual(Object.fromEntries(new URL(shown[0].options.navigate).searchParams), { conn: 'n1', target: 'bob', ts: '7', from: 'bob', mid: '9' });
});

// A Cache Storage in memory (the worker keeps the page's lock and tap-link reports there).
function memoryCaches({ slow = 0 } = {}) {
  const stores = new Map();
  const wait = () => (slow ? new Promise(r => setTimeout(r, slow)) : null);
  const keyOf = k => (typeof k === 'string' ? new URL(k, origin).pathname : new URL(k.url).pathname);
  return {
    open: async name => {
      if (!stores.has(name)) stores.set(name, new Map());
      const m = stores.get(name);
      return {
        put: async (k, v) => { m.set(keyOf(k), await v.text()); },
        match: async k => (m.has(keyOf(k)) ? new Response(m.get(keyOf(k))) : undefined),
        keys: async () => { await wait(); return [...m.keys()].map(path => ({ url: origin + path })); },
        delete: async k => m.delete(keyOf(k)),
      };
    },
    delete: async name => stores.delete(name),
    keys: async () => [...stores.keys()],
    match: async () => undefined,
  };
}
// The page has said: unlocked, auto-lock off (so pushes show their text).
async function unlocked(dispatch) {
  let v = 1000;
  await Promise.all(dispatch('message', { data: { type: 'device_activity', at: Date.now(), mins: 0, v: ++v } }).work);
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: false, v: ++v } }).work);
  await Promise.all(dispatch('message', { data: { type: 'vault_lock', locked: false, v: ++v } }).work);
}
const linkOf = n => (n.options.navigate ? Object.fromEntries(new URL(n.options.navigate).searchParams) : null);
const gpush = { title: 'CryptIRC \u2014 #general (Net)', body: '<eve> gh0st: hi', conn_id: 'n1', target: '#general', from: 'eve', ts: 11, msg_id: 5 };

test('an iPad home-screen app reporting a Mac gets the link once the page says so; a Mac never does', async () => {
  const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15';
  const caches = memoryCaches();
  const { dispatch, shown } = worker('/cryptirc', { ua: MAC, cacheStorage: caches });
  await Promise.all(dispatch('push', { data: { json: () => gpush } }).work);
  assert.equal(shown[0].options.navigate, undefined);
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: false, v: 3000 } }).work);
  await Promise.all(dispatch('push', { data: { json: () => ({ ...gpush, ts: 13 }) } }).work);
  assert.equal(linkOf(shown[1]).target, '#general');
  // a worker started later reads the stored report
  const again = worker('/cryptirc', { ua: MAC, cacheStorage: caches });
  await Promise.all(again.dispatch('push', { data: { json: () => ({ ...gpush, ts: 14 }) } }).work);
  assert.equal(linkOf(again.shown[0]).target, '#general');
});

test('on an iPhone, locking shows a readable alert again without its text and keeps its link', async () => {
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: memoryCaches(), tray: true });
  await unlocked(dispatch);
  await Promise.all(dispatch('push', { data: { json: () => gpush } }).work);
  assert.equal(shown[0].options.body, gpush.body, 'the first alert shows its text');
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: true, v: 5000 } }).work);
  const again = shown.slice(1).find(n => n.options.tag === shown[0].options.tag && /Unlock CryptIRC/.test(n.options.body));
  assert.ok(again, 'shown again without its text');
  assert.equal(again.options.silent, true);
  assert.deepEqual(linkOf(again), { conn: 'n1', target: '#general', ts: '11', from: 'eve', mid: '5' });
});

test('a hold reported earlier does not count once no app window is open (iOS ended the app)', async () => {
  const caches = memoryCaches();
  const open = [{ url: origin + '/cryptirc/', visibilityState: 'hidden', focused: false, postMessage() {}, focus: async () => {} }];
  const w1 = worker('/cryptirc', { ua: IPHONE, cacheStorage: caches, windows: open });
  await Promise.all(w1.dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 6000 } }).work);
  await Promise.all(w1.dispatch('push', { data: { json: () => gpush } }).work);
  assert.equal(w1.shown[0].options.navigate, undefined, 'app open with a draft: no link');
  const w2 = worker('/cryptirc', { ua: IPHONE, cacheStorage: caches, windows: [] });
  await Promise.all(w2.dispatch('push', { data: { json: () => gpush } }).work);
  assert.equal(linkOf(w2.shown[0]).target, '#general', 'no app window: the link');
});


test('on an iPhone, work the page cannot keep holds the link off new alerts; a report never shows alerts again', async () => {
  const appWindow = [{ url: origin + '/cryptirc/', visibilityState: 'visible', focused: false, postMessage() {}, focus: async () => {} }];
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: memoryCaches(), tray: true, windows: appWindow });
  await Promise.all(dispatch('push', { data: { json: () => gpush } }).work);
  assert.deepEqual(linkOf(shown[0]), { conn: 'n1', target: '#general', ts: '11', from: 'eve', mid: '5' });
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 2000 } }).work);
  assert.equal(shown.length, 1, 'no alert is shown again');
  await Promise.all(dispatch('push', { data: { json: () => ({ ...gpush, ts: 12, msg_id: 6 }) } }).work);
  assert.equal(shown[1].options.navigate, undefined);
  // an older report arriving late changes nothing
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: false, v: 1500 } }).work);
  await Promise.all(dispatch('push', { data: { json: () => ({ ...gpush, ts: 13, msg_id: 7 }) } }).work);
  assert.equal(shown[2].options.navigate, undefined);
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: false, v: 2100 } }).work);
  assert.equal(shown.length, 3, 'no alert is shown again');
  await Promise.all(dispatch('push', { data: { json: () => ({ ...gpush, ts: 14, msg_id: 8 }) } }).work);
  assert.deepEqual(linkOf(shown[3]), { conn: 'n1', target: '#general', ts: '14', from: 'eve', mid: '8' });
});

test('on an iPhone an alert keeps the link decision it was first shown with when a lock shows it again', async () => {
  const caches = memoryCaches();
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: caches, tray: true, windows: [] });
  await unlocked(dispatch);
  await Promise.all(dispatch('push', { data: { json: () => gpush } }).work);
  assert.ok(shown[0].options.navigate && shown[0].options.data.tapLink === true);
  // a hold stored (a reply started), then iOS ended the app; a lock shows the alert again
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 8000 } }).work);
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: true, v: 8001 } }).work);
  const again = shown.slice(1).filter(n => n.options.tag === shown[0].options.tag);
  assert.ok(again.length >= 1 && again.every(n => n.options.navigate === shown[0].options.navigate && /Unlock/.test(n.options.body)));
  // and one first shown without the link (work in an open app) stays without it
  const w = worker('/cryptirc', { ua: IPHONE, cacheStorage: memoryCaches(), tray: true, windows: [{ url: origin + '/cryptirc/', visibilityState: 'visible', focused: false, postMessage() {}, focus: async () => {} }] });
  await unlocked(w.dispatch);
  await Promise.all(w.dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 9000 } }).work);
  await Promise.all(w.dispatch('push', { data: { json: () => gpush } }).work);
  assert.equal(w.shown[0].options.navigate, undefined);
  await Promise.all(w.dispatch('message', { data: { type: 'tap_link', device: true, hold: false, v: 9001 } }).work);
  await Promise.all(w.dispatch('message', { data: { type: 'device_lock', locked: true, v: 9002 } }).work);
  const re = w.shown.slice(1).filter(n => n.options.tag === w.shown[0].options.tag && /Unlock/.test(n.options.body));
  assert.ok(re.length >= 1, 'shown again without its text');
  assert.ok(re.every(n => n.options.navigate === undefined));
});

test('a report of work arriving while a push is being prepared counts for that push', async () => {
  const appWindow = [{ url: origin + '/cryptirc/', visibilityState: 'visible', focused: false, postMessage() {}, focus: async () => {} }];
  // (the browser takes a while listing what is up; the report comes in meanwhile)
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: memoryCaches(), windows: appWindow, listDelay: 80 });
  const push = dispatch('push', { data: { json: () => gpush } });
  await new Promise(r => setTimeout(r, 30));
  dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 9500 } });
  await Promise.all(push.work);
  assert.equal(shown[0].options.navigate, undefined);
});

test('an alert shown by an older version (no link decision kept) gets no link when a lock shows it again', async () => {
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: memoryCaches(), tray: true });
  await unlocked(dispatch);
  // (as 0.5.53 showed it: no navigate, no data.tapLink)
  shown.push({ title: 'CryptIRC', options: { body: '<eve> hi', tag: 'cryptirc:n1:#general', data: { conn_id: 'n1', target: '#general', from: 'eve', ts: 3, hasText: true } } });
  await Promise.all(dispatch('message', { data: { type: 'device_lock', locked: true, v: 9600 } }).work);
  const re = shown.slice(1).filter(n => n.options.tag === 'cryptirc:n1:#general' && /Unlock/.test(n.options.body));
  assert.ok(re.length >= 1);
  assert.ok(re.every(n => n.options.navigate === undefined && n.options.data.tapLink === false));
});

test('a lock arriving while a cold worker reads the link state still keeps the text off the first alert', async () => {
  const caches = memoryCaches();
  const warm = worker('/cryptirc', { ua: IPHONE, cacheStorage: caches });
  await unlocked(warm.dispatch);
  // a worker started later (nothing in memory: it reads storage, slowly)
  const slowCaches = { ...caches, open: async name => { const c = await caches.open(name); return { ...c, keys: async () => { await new Promise(r => setTimeout(r, 80)); return c.keys(); } }; } };
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: slowCaches });
  const push = dispatch('push', { data: { json: () => gpush } });
  // (the lock comes while the link state is being read: after the lock state was read)
  await new Promise(r => setTimeout(r, 300));
  dispatch('message', { data: { type: 'device_lock', locked: true, v: 9700 } });
  await Promise.all(push.work);
  assert.ok(!shown[0].options.body.includes('gh0st: hi'), 'no text: ' + shown[0].options.body);
});

test('with work reported, a window that opened while a push was being prepared still counts', async () => {
  const caches = memoryCaches();
  const windows = [];
  const { dispatch, shown } = worker('/cryptirc', { ua: IPHONE, cacheStorage: caches, windows, listDelay: 80 });
  await Promise.all(dispatch('message', { data: { type: 'tap_link', device: true, hold: true, v: 9800 } }).work);
  const push = dispatch('push', { data: { json: () => gpush } });
  await new Promise(r => setTimeout(r, 30));
  windows.push({ url: origin + '/cryptirc/', visibilityState: 'visible', focused: false, postMessage() {}, focus: async () => {} });
  await Promise.all(push.work);
  assert.equal(shown[0].options.navigate, undefined);
});
