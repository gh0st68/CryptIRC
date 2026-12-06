import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import vm from 'node:vm';

const source = await readFile(new URL('../static/sw.js', import.meta.url), 'utf8');
const origin = 'https://local.test';

function worker(prefix, { fetch, put, windows = [], cacheStorage } = {}) {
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
      clients: { matchAll: async () => windows, openWindow: async url => opened.push(url) },
      registration: { showNotification: async (title, options) => shown.push({ title, options }) },
    },
    fetch: fetch || (async () => response),
    caches: cacheStorage || { open: async () => cache, match: async () => null },
    URL, Response,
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
      return { put: async (k, v) => { m.set(String(k), v); }, match: async k => m.get(String(k)), keys: async () => [] };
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
  await Promise.all(dispatch('push', { data: { json: () => data } }).work);
  assert.equal(shown[1].options.body, data.body, 'the full text again after unlock');
});
