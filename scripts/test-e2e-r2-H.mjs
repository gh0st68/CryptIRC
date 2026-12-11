// r2 group H — DSE-3-2, server-enforced revocation of remembered browsers (decision 4).
//   A remembered browser stores { v:4, dev, l, w }: the raw master key sealed (AES-GCM) under
//   HKDF(l = local non-extractable key, salt = per-browser server secret). The server
//   releases the secret only to a listed, unrevoked browser of the account (src/e2e_devices.rs,
//   Rust tests there); revoking deletes it, so a revoked browser cannot open its copy even
//   when developer tools call the low-level functions directly.
// The whole engine runs in a VM with an in-memory IndexedDB and a small fake of the server's
// registry (same rules as e2e_devices.rs). No server, no browser.
// Usage: node scripts/test-e2e-r2-H.mjs      (E2E_JS=<path> runs it against another e2e.js)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const USER = 'alice';
const CODE = 'A'.repeat(43);
const b64 = bytes => Buffer.from(bytes).toString('base64');

// The server's registry, as e2e_devices.rs: one secret per listed id, deleted on revoke.
function fakeServer() {
  const listed = new Map(), revoked = new Set();
  return {
    listed, revoked, down: false, vaultUnlocked: true, revokedAll: false, asked: [],
    register(id, legacy) {
      if (revoked.has(id) || (legacy && this.revokedAll && !listed.has(id))) return { ok: false };
      if (!listed.has(id)) listed.set(id, b64(webcrypto.getRandomValues(new Uint8Array(32))));
      return { ok: true, secret: listed.get(id) };
    },
    secret(id) {
      if (this.down) return null;                                   // no answer
      if (!this.vaultUnlocked) return { ok: false, error: true };
      // r2fx (L-3): only a revoked id reads as revoked; an id the registry does not know is "unknown".
      return listed.has(id) ? { ok: true, secret: listed.get(id) } : revoked.has(id) ? { ok: false } : { ok: false, unknown: true };
    },
    revoke(id) { listed.delete(id); revoked.add(id); },
  };
}

async function fixture() {
  const idb = new Map(), notices = [], prompts = [], ws = [];
  const server = fakeServer();
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, Uint8Array,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => USER, wsend: () => true,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  Object.assign(context, { __idb: idb, __notices: notices, __prompts: prompts, __ws: ws, __server: server });
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [];
    const req = fn({
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(key); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(key, value)); },
      delete(key) { queue.push(() => __idb.delete(key)); },
    });
    while (queue.length) queue.shift()();
    return req?.result;
  };
  _e2eSys = (_t, text) => __notices.push(text);
  _e2eToast = text => __notices.push('toast: ' + text);
  _e2eStatusTarget = () => 'status';
  updateE2EIndicator = () => {};
  _e2eBcPost = () => {};
  _e2eWs = async m => { __ws.push(m); if (m.type === 'e2e_device_revoke') __server.revoke(m.id); return true; };
  globalThis.__code = ${JSON.stringify(CODE)};
  _e2ePrompt = async (text) => { __prompts.push(text); return __code; };
  _e2eReq = async (msg) => {
    __server.asked.push(msg);
    if (msg.type === 'e2e_load_keyring') return { type: 'e2e_keyring', blob: __kr, migrated: true };
    if (msg.type === 'e2e_device_register') { const r = __server.register(msg.id, msg.legacy); return r && { type: 'e2e_device_status', id: msg.id, ...r }; }
    if (msg.type === 'e2e_device_secret') { const r = __server.secret(msg.id); return r && { type: 'e2e_device_secret', id: msg.id, ...r }; }
    // r2fx (L-5): forgets go through a request that waits for the server's confirmation.
    if (msg.type === 'e2e_device_revoke' && msg.id) { __server.revoke(msg.id); return { type: 'e2e_device_revoked', id: msg.id, count: 1 }; }
    return null;
  };
  _e2eDev = () => ({ st: '', seq: 0 });`);
  // A v3 keyring and its pin, as after setup.
  const master = webcrypto.getRandomValues(new Uint8Array(32));
  context.__master = master;
  const kr = await run(`_e2eWrapKeyring(new Uint8Array(__master), null, __code, '${USER}')`);
  context.__kr = kr;
  const pin = await run(`_e2eKeyringPin(__kr)`);
  idb.set('pin:' + USER, { ...pin, previous: false });
  const masterKey = await run(`_e2eImportAesKey(new Uint8Array(__master))`);
  return { run, context, idb, notices, prompts, ws, server, kr, pin, master, masterKey };
}
// The state of a page that opened encryption and finished loading (remembering allowed).
function ready(f) {
  f.context.__mk = f.masterKey;
  f.run(`E2E._vaultUp = true; E2E.keyReady = true; E2E._bootPhase = 'ready'; E2E._resyncPending = false;
    E2E.e2eEncKey = __mk; E2E._rememberPin = ${JSON.stringify(f.pin.digest)}; E2E._lockReason = null;`);
}
// A fresh page load of this browser (nothing in memory).
function reload(f) {
  f.run(`E2E.keyReady = false; E2E._bootPhase = 'loading'; E2E.e2eEncKey = null; E2E._rememberPin = null;
    E2E._lockReason = null; E2E._openedFromRemembered = false; E2E._rememberUpgradeNoted = false; E2E._coldRemembered = null;`);
  f.prompts.length = 0; f.notices.length = 0;
}
const open = (f, interactive) => f.run(`_e2eOpenKeys({ blob: __kr, migrated: true }, '${USER}', E2E._lockGen, null, ${interactive})`);
// Does `key` decrypt what the account's master key encrypts?
async function opensWithMaster(f, key) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12)), body = new Uint8Array([7, 7, 7]);
  const ct = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, f.masterKey, body);
  try { return Buffer.from(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct)).equals(Buffer.from(body)); }
  catch (_) { return false; }
}
async function remember(f) {
  ready(f);
  assert.equal(await f.run('e2eSetRememberDevice(true)'), true);
  return f.idb.get('m:' + USER);
}

test('remember: asks for the recovery code once and stores only a sealed copy', async () => {
  const f = await fixture();
  const rec = await remember(f);
  assert.deepEqual(f.prompts, ['Enter your recovery code to remember encryption on this browser.']);
  assert.equal(rec.v, 4);
  assert.equal(rec.optIn, true);
  assert.equal(rec.k, undefined, 'no usable key in storage');
  assert.equal(rec.l.extractable, false, 'the local key cannot be read out');
  assert.deepEqual([...rec.l.usages], ['deriveKey']);
  assert.ok(f.server.listed.has(rec.dev), 'registered with the server');
  assert.equal(await f.run('e2eRememberDeviceStatus()'), true);
  // A wrong code saves nothing.
  const g = await fixture();
  ready(g);
  g.context.__code = 'B'.repeat(43);
  assert.equal(await g.run('e2eSetRememberDevice(true)'), false);
  assert.equal(g.idb.has('m:' + USER), false);
});

test('remember → reload → auto-open with the secret the server releases', async () => {
  const f = await fixture();
  const rec = await remember(f);
  reload(f);
  f.server.asked.length = 0;
  const opened = await open(f, false);
  assert.ok(opened, 'opens without the recovery code');
  assert.deepEqual(f.prompts, [], 'no prompt');
  assert.equal(opened.keys.k.extractable, false);
  assert.equal(await opensWithMaster(f, opened.keys.k), true, 'it is the account master key');
  assert.equal(f.run('E2E._openedFromRemembered'), true);
  assert.deepEqual(JSON.parse(JSON.stringify(f.server.asked)), [{ type: 'e2e_device_secret', id: rec.dev }]);
});

test('revoked: the browser cannot open its copy, even calling the low-level functions directly', async () => {
  const f = await fixture();
  const rec = await remember(f);
  // The owner revokes this browser from another device; this one is offline, so it never
  // hears about it and keeps everything in its storage (the thief case).
  f.server.revoke(rec.dev);
  const stolen = f.idb.get('m:' + USER);
  // 1. The honest path: no automatic open; the copy is deleted; the recovery code is asked.
  reload(f);
  assert.equal(await open(f, false), null);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.ok(f.notices.some(n => /no longer remembers encrypted chats/.test(n)));
  reload(f);
  f.idb.set('m:' + USER, stolen);
  const viaCode = await open(f, true);
  assert.equal(f.prompts.length, 1, 'falls back to the recovery code');
  assert.ok(viaCode && await opensWithMaster(f, viaCode.keys.k));
  // 2. Developer tools with the stored copy: the server answers "not listed"...
  f.context.__stolen = stolen;
  assert.equal((await f.run(`_e2eOpenRemembered('${USER}', __stolen)`)).status, 'revoked');
  // ...and nothing in storage opens it: not without a secret, not with a guessed one,
  // not with the old one of another browser, and the local key cannot be exported.
  for (const guess of [b64(new Uint8Array(32)), b64(webcrypto.getRandomValues(new Uint8Array(32)))]) {
    await assert.rejects(f.run(`_e2eUnsealRemembered(__stolen, '${guess}', '${USER}')`));
  }
  await assert.rejects(f.run(`_e2eUnsealRemembered(__stolen, '', '${USER}')`));
  await assert.rejects(webcrypto.subtle.exportKey('raw', stolen.l));
  for (const v of Object.values(stolen)) {
    if (v && typeof v === 'object' && 'usages' in v) assert.equal(await opensWithMaster(f, v).catch(() => false), false, 'no stored key decrypts');
  }
  // The server's secret for that id is gone for good (a revoked id never registers again).
  assert.equal(f.server.listed.has(rec.dev), false);
  assert.equal(f.server.register(rec.dev, false).ok, false);
});

test('"forget other browsers" and "forget saved key" delete the server secret too', async () => {
  const f = await fixture();
  const rec = await remember(f);
  f.run(`_e2eReq = async (msg, type, _t, match) => { __server.asked.push(msg);
    if (msg.type === 'e2e_device_revoke') { for (const id of [...__server.listed.keys()]) if (msg.id ? id === msg.id : id !== msg.keep) __server.revoke(id);
      const ev = { type, id: msg.id, keep: msg.keep, count: 1 }; return match(ev) ? ev : null; } return null; };`);
  f.server.register('oooooooooooooooooooooo', false);
  assert.equal(await f.run('e2eForgetRememberedDevices(null)'), 1);
  assert.equal(f.server.listed.has('oooooooooooooooooooooo'), false, 'the other browser lost its secret');
  assert.equal(f.server.listed.has(rec.dev), true, 'this one kept its own');
  ready(f);
  assert.equal(await f.run('e2eSetRememberDevice(false)'), true);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.equal(f.server.listed.has(rec.dev), false, '"Forget saved encryption key" removes the secret');
});

test('server error or no answer: no automatic open, recovery prompt, the copy is kept', async () => {
  for (const mode of ['down', 'locked']) {
    const f = await fixture();
    const rec = await remember(f);
    reload(f);
    if (mode === 'down') f.server.down = true; else f.server.vaultUnlocked = false;
    assert.equal(await open(f, false), null, mode + ': fail closed');
    assert.equal(f.idb.get('m:' + USER), rec, mode + ': the copy is kept');
    assert.ok(f.notices.some(n => /Could not reach the server/.test(n)));
    reload(f);
    const opened = await open(f, true);
    assert.deepEqual(f.prompts, ['Enter your E2E recovery code to unlock encrypted chats on this device.']);
    assert.ok(opened && await opensWithMaster(f, opened.keys.k), mode + ': the recovery code still opens');
    assert.equal(f.idb.get('m:' + USER), rec, mode + ': still kept after the code');
    // The server is back: the next load opens on its own again.
    f.server.down = false; f.server.vaultUnlocked = true;
    reload(f);
    assert.ok(await open(f, false), mode + ': remembered again once the server answers');
  }
});

test('a copy the released secret does not open is removed (it never could)', async () => {
  const f = await fixture();
  const rec = await remember(f);
  f.server.listed.set(rec.dev, b64(webcrypto.getRandomValues(new Uint8Array(32))));
  reload(f);
  assert.equal(await open(f, false), null);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.ok(f.notices.some(n => /could not be opened, so it was removed/.test(n)));
});

test('migration: an old-format key stops opening, is removed, and the browser remembers again after the code', async () => {
  for (const dev of ['mmmmmmmmmmmmmmmmmmmmmm', undefined]) {
    const f = await fixture();
    if (dev) f.server.register(dev, false);                       // round 1: listed, no use of the secret
    f.idb.set('m:' + USER, dev ? { v: 3, k: f.masterKey, optIn: true, dev } : { v: 3, k: f.masterKey, optIn: true });
    reload(f);
    // Page load after the update: no automatic open, one clear explanation, the old key is gone.
    assert.equal(await open(f, false), null);
    const marker = f.idb.get('m:' + USER);
    assert.deepEqual({ ...marker }, dev ? { v: 4, optIn: true, pending: true, dev } : { v: 4, optIn: true, pending: true });
    assert.equal(Object.values(marker).some(v => v && typeof v === 'object'), false, 'no key left in storage');
    assert.equal(f.notices.filter(n => n.includes('For better protection, enter your recovery code once more on this browser to keep remembering encryption here.')).length, 1);
    assert.equal(await open(f, false), null);
    assert.equal(f.notices.filter(n => /For better protection/.test(n)).length, 1, 'said once per page');
    // Without the code the account works as an un-remembered browser: Cancel is fine.
    reload(f);
    f.context.__code = null;
    assert.equal(await open(f, true), null);
    assert.equal(f.prompts[0], 'For better protection, enter your recovery code once more on this browser to keep remembering encryption here.');
    assert.equal(f.idb.get('m:' + USER).pending, true, 'the wish to remember is kept');
    // With the code: opens, and the boot remembers again in the new format.
    reload(f);
    f.context.__code = CODE;
    const opened = await open(f, true);
    // r2fx (L-1): handed over held encrypted under a throwaway key, never as raw bytes.
    assert.ok(opened.remember && opened.remember.held && opened.remember.held.k.extractable === false);
    assert.equal(opened.remember.raw, undefined);
    assert.equal(opened.keys.raw, undefined, 'the raw bytes are not handed to the key state');
    assert.equal(opened.keys.held, undefined);
    f.context.__opened = opened;
    ready(f);
    await f.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
    const rec = f.idb.get('m:' + USER);
    assert.equal(rec.v, 4);
    assert.equal(rec.pending, undefined);
    if (dev) assert.equal(rec.dev, dev, 'keeps its place in the list');
    const reg = f.server.asked.find(m => m.type === 'e2e_device_register');
    assert.equal(reg.legacy, !dev, 'a key from before the list re-registers as such');
    assert.ok(f.notices.some(n => /remembers encrypted chats again/.test(n)));
    reload(f);
    assert.ok(await open(f, false), 'and opens on its own again');
  }
});

test('migration: a browser revoked meanwhile does not remember again', async () => {
  const f = await fixture();
  const dev = 'mmmmmmmmmmmmmmmmmmmmmm';
  f.server.revoke(dev);
  f.idb.set('m:' + USER, { v: 4, optIn: true, pending: true, dev });
  reload(f);
  const opened = await open(f, true);
  f.context.__opened = opened;
  ready(f);
  await f.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.ok(f.notices.some(n => /no longer remembers encrypted chats/.test(n)));
  // "Forget all others" also closes the path for a key saved before the list existed.
  const g = await fixture();
  g.server.revokedAll = true;
  g.idb.set('m:' + USER, { v: 4, optIn: true, pending: true });
  reload(g);
  g.context.__opened = await open(g, true);
  ready(g);
  await g.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
  assert.equal(g.idb.has('m:' + USER), false);
});

test('the boot hands the raw key to the re-remember step only once ready, and zeroes it', async () => {
  const f = await fixture();
  const raw = new Uint8Array(f.master);
  f.context.__raw = raw;
  // r2fx (L-1): the raw bytes are held encrypted at once (and zeroed), and dropped after the boot.
  f.context.__held = await f.run('_e2eHoldRaw(__raw)');
  assert.equal(raw.every(b => b === 0), true, 'zeroed as soon as they are held');
  f.context.__mk = f.masterKey;
  f.run(`globalThis.__calls = [];
    _e2eOpenKeys = async () => ({ keys: { k: __mk }, pin: null, next: { digest: ${JSON.stringify(f.pin.digest)}, previous: false },
      remember: { held: __held, prior: { v: 4, optIn: true, pending: true } } });
    _e2eLoadState = async () => { E2E.state = { idfp: 'own' }; return true; }; _e2eXLock = async (_n, fn) => fn(); _e2eSaveKeyringPin = async () => true;
    _e2eRetireUnconsentedKey = async () => true; _e2eLoadIdentity = async () => { E2E.identityReady = true; };
    _e2eRestoreSessions = async () => {}; e2eEnsureOTPKs = async () => {}; _e2eStartPqPublication = () => {};
    _e2eWs = async () => true; _e2eReleaseLockedHold = () => {};
    _e2eFinishRememberUpgrade = async (user, held) => { __calls.push([user, E2E._bootPhase, E2E._rememberPin,
      await _e2eUseHeldRaw(held, raw => raw.length === 32 && raw.some(b => b !== 0))]); };
    _e2eReq = async (msg) => msg.type === 'e2e_load_keyring' ? { type: 'e2e_keyring', blob: __kr, migrated: true, has_identity: true } : null;
    E2E._vaultUp = true;`);
  await f.run('_e2eBoot(null)');
  assert.deepEqual(JSON.parse(JSON.stringify(f.run('__calls'))), [[USER, 'ready', f.pin.digest, true]]);
  assert.equal(f.context.__held.k, null, 'dropped after use');
  assert.equal(f.context.__held.ct, null);
});

test('a check before encryption has loaded uses the sealed copy too (and only that)', async () => {
  const f = await fixture();
  const rec = await remember(f);
  reload(f);
  const got = await f.run(`_e2eRememberedDeviceKey('${USER}')`);
  assert.ok(got && await opensWithMaster(f, got.k));
  assert.equal(got.dev, rec.dev);
  const before = f.server.asked.length;
  await f.run(`_e2eRememberedDeviceKey('${USER}')`);
  assert.equal(f.server.asked.length, before, 'one answer serves the page for a while');
  f.server.revoke(rec.dev);
  f.run('E2E._coldRemembered = null');
  assert.equal(await f.run(`_e2eRememberedDeviceKey('${USER}')`), null, 'revoked');
  f.idb.set('m:' + USER, { v: 3, k: f.masterKey, optIn: true });
  f.run('E2E._coldRemembered = null');
  assert.equal(await f.run(`_e2eRememberedDeviceKey('${USER}')`), null, 'an old-format key is not used');
});

test('a revocation event still drops the copy and locks chats opened from it', async () => {
  const f = await fixture();
  const rec = await remember(f);
  reload(f);
  assert.ok(await open(f, false));
  f.run(`E2E.keyReady = true; E2E._bootPhase = 'ready'; _e2eDevSessWipe = async () => {};`);
  await f.run(`_e2eOnDeviceRevoked({ id: '${rec.dev}', count: 1 })`);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.equal(f.run('E2E.keyReady'), false);
  // A vault lock (not this browser's own auto-lock) also forgets it, on the server too.
  const g = await fixture();
  const r2 = await remember(g);
  g.run(`_e2eDevSessWipe = async () => {};`);
  await g.run('e2eOnVaultLocked({ deviceOnly: true })');
  assert.equal(g.idb.get('m:' + USER), r2, 'device auto-lock keeps it');
  await g.run('e2eOnVaultLocked()');
  assert.equal(g.idb.has('m:' + USER), false);
  assert.equal(g.server.listed.has(r2.dev), false);
});
