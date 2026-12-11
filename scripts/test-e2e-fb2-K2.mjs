// K2 (round 2, follow-up of fixer K's FB2-3-3 device lock, after the review's K-R1 and K-R3).
// The server-side device lock (while a browser is auto-locked, the server gives its
// remembered-encryption secret to nobody until the vault passphrase is entered on it) could
// outlive the browser's own lock flag: nothing on that browser lifted it any more, and every
// load said "Could not reach the server … or reload to try again".
//   R1  another session of the account locked a listed browser (it was never told)
//   R2  an IndexedDB hiccup during the unlock sent it without the browser's id
//   R3  a second tab reconnecting during the unlock told the server "locked" again
//   +   an unlock reply lost before a fast reconnect left the server unlocked under a locked
//       screen; the lock frame waited in the paced E2E queue; a lock whose flag could not be
//       stored was not told; the passphrase stayed in the field during the id lookup.
// (The server side: src/e2e_devices.rs k2_*, src/main.rs fb2_k_tests::a_locked_browser_*.)
//
// Offline, like scripts/test-e2e-fb2-K.mjs (whose vm harness this file reuses): the shipped
// static/e2e.js runs whole in a node vm against an in-memory stand-in for the server, and the
// device-lock functions of static/app.js (doUnlock, _deviceUnlock, the dispatcher wrapper,
// the lock flag) run in the same page. No server, browser, network or user data.
// Usage: node scripts/test-e2e-fb2-K2.mjs [path/to/e2e.js] [path/to/app.js]
// (the paths let the same checks run against the tree before the fix to show what they catch).
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const USER = 'alice';
const te = new TextEncoder();
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const sha256hex = s => createHash('sha256').update(s).digest('hex');
const plain = v => JSON.parse(JSON.stringify(v));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (fn, ms = 6000) => { for (let i = 0; i < ms / 10 && !fn(); i++) await sleep(10); return !!fn(); };
const DEV_KEY = 'cryptirc_e2e_dev_' + USER;

// ── Sealed records, made the way the browser makes them ──────────────────────────────────
const blobAad = ctx => te.encode(`CryptIRC-E2E-BLOB-v3\n${ctx}`);
async function gcm(raw, pt, aad) {
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = rand(12);
  return Buffer.concat([iv, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, pt))]);
}
const bytesOf = v => v instanceof Uint8Array ? v : te.encode(typeof v === 'string' ? v : JSON.stringify(v));
const sealV3 = async (master, ctx, v) => 'e2e3.' + b64(await gcm(master, bytesOf(v), blobAad(ctx)));
const sess = name => 'session\n' + name, chan = name => 'chan\n' + name;
const newCode = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function scratch() {
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
    console: { log() {}, warn() {}, error() {} }, currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
  context.window = context;
  vm.runInContext(ENGINE, context);
  return context;
}
const tools = scratch();
async function makeIdentity() {
  const dhKeyPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const signKeyPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const json = JSON.stringify(await tools.exportIdentityKeys({ dhKeyPair, signKeyPair }));
  const pub = [await tools.exportPub(dhKeyPair.publicKey, 'ECDH'), await tools.exportPub(signKeyPair.publicKey, 'ECDSA')];
  return { json, pub, idfp: await tools.e2eLegacyIdentityFingerprint(...pub), fp: await tools.computeIdentityFingerprint(...pub) };
}
const makeSession = epoch => ({ RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 3, Nr: 0, PN: 0,
  DHs: { pub: b64(rand(65)), priv: {} }, DHr: b64(rand(65)), isInitiator: true, epoch });

// ── The account as the server stores it (src/e2e.rs, src/e2e_devices.rs, src/main.rs) ────
function makeServer(store) {
  const s = { keyring: { blob: '', migrated: false }, identity: '', sessions: new Map(), channels: new Map(),
    devices: new Map(), revoked: new Set(), locked: new Set(), frames: [], clients: new Set(), lie: null,
    vaultPass: 'vault passphrase for alice', holdUnlockReply: false, heldReplies: [], ...store };
  s.handle = async (m, reply) => {
    s.frames.push(m);
    const lie = s.lie?.(m);
    if (lie) return reply(lie);
    switch (m.type) {
      case 'e2e_load_keyring': return reply({ type: 'e2e_keyring', blob: s.keyring.blob, migrated: s.keyring.migrated, has_identity: !!s.identity,
        needs_legacy: false, peers: [...s.sessions.keys()].filter(p => !p.startsWith('__')), channels: [...s.channels.keys()] });
      case 'e2e_store_keyring': {
        if ((m.expect || '') !== s.keyring.blob && m.blob !== s.keyring.blob)
          return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: true, blob: s.keyring.blob });
        s.keyring = { blob: m.blob, migrated: s.keyring.migrated || !!m.migrated };
        return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: false });
      }
      case 'e2e_load_identity': return reply({ type: 'e2e_identity_blob', blob: s.identity });
      case 'e2e_store_identity': if (m.expect === undefined || m.expect === s.identity) s.identity = m.blob; return;
      case 'e2e_list_sessions': return reply({ type: 'e2e_session_list', partners: [...s.sessions.keys()] });
      case 'e2e_load_session': return reply({ type: 'e2e_session', partner: m.partner, req: m.req, blob: s.sessions.get(m.partner) || '',
        ...(m.with_floor ? { floor_blob: '' } : {}) });
      case 'e2e_store_session': case 'e2e_commit_session': {
        const cur = s.sessions.get(m.partner) || '';
        if (m.expect !== undefined && m.expect !== (cur ? sha256hex(cur) : ''))
          return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, conflict: cur });
        s.sessions.set(m.partner, m.blob);
        return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, ok: true });
      }
      case 'e2e_delete_session': s.sessions.delete(m.partner); return;
      case 'e2e_list_channel_keys': return reply({ type: 'e2e_channel_list', channels: [...s.channels.keys()], req: m.req });
      case 'e2e_load_channel_key': return reply({ type: 'e2e_channel_key', channel: m.channel, blob: s.channels.get(m.channel) || '', req: m.req });
      case 'e2e_store_channel_key': s.channels.set(m.channel, m.blob); return;
      case 'e2e_publish_bundle': s.bundle = m.bundle; return;
      // ── remembered browsers, with the device lock (FB2-3-3; src/e2e_devices.rs) ──
      case 'e2e_device_register': {
        if (s.revoked.has(m.id)) return reply({ type: 'e2e_device_status', id: m.id, ok: false });
        if (s.locked.has(m.id)) return reply({ type: 'e2e_device_status', id: m.id, ok: false, error: true });
        if (!s.devices.has(m.id)) s.devices.set(m.id, b64(rand(32)));
        return reply({ type: 'e2e_device_status', id: m.id, ok: true, secret: s.devices.get(m.id) });
      }
      case 'e2e_device_secret':   // K2: a locked browser is answered "locked" (with error, for older pages)
        if (s.locked.has(m.id)) return reply({ type: 'e2e_device_secret', id: m.id, ok: false, error: true, locked: true });
        return reply(s.devices.has(m.id) ? { type: 'e2e_device_secret', id: m.id, ok: true, secret: s.devices.get(m.id) }
          : { type: 'e2e_device_secret', id: m.id, ok: false });
      case 'e2e_device_revoke': {
        const gone = [...s.devices.keys()].filter(id => m.id ? id === m.id : id !== m.keep);
        for (const id of gone) { s.devices.delete(id); s.revoked.add(id); s.locked.delete(id); }
        return;
      }
      case 'e2e_device_list': return reply({ type: 'e2e_device_list', devices: [...s.devices.keys()].map(id => ({ id, label: 'Browser', created: 1, last_seen: 1, ...(s.locked.has(id) ? { locked: true } : {}) })) });
      case 'e2e_device_lock': if (s.devices.has(m.id)) s.locked.add(m.id); return;
      // src/main.rs UnlockVault: the passphrase is checked; only a proven one lifts the lock
      // it names, before the answer (vault_verified) goes to this socket alone.
      case 'unlock_vault': {
        if (m.passphrase !== s.vaultPass) return reply({ type: 'vault_error', message: 'Incorrect passphrase' });
        if (typeof m.device === 'string') s.locked.delete(m.device);
        const answer = { type: 'vault_unlocked', vault_verified: true, e2e_migrated: s.keyring.migrated };
        if (s.holdUnlockReply) { s.heldReplies.push(() => reply(answer)); return; }
        return reply(answer);
      }
      default: return;
    }
  };
  return s;
}

// One browser: the whole engine with its own localStorage / IndexedDB stand-ins (pass the
// same `disk` again for "the same browser after a reload"). `b.drop(frame)`: the connection
// is gone for that frame (wsend says so). `b.refuse(key)`: localStorage does not take it.
// `b.devLocked`: this browser's own lock (app.js encryptionDeviceLocked).
function browser(server, { user = USER, disk = { ls: new Map(), idb: new Map() }, code = null } = {}) {
  const notices = [], prompts = [], frames = [], errors = [];
  const b = { server, disk, notices, prompts, frames, errors, code, answerDialogs: [], shownCode: null, closed: false,
    drop: null, refuse: null, devLocked: false, vaultAnswer: null, app: false };
  const localStorage = { getItem: k => disk.ls.has(k) ? disk.ls.get(k) : null,
    setItem: (k, v) => { if (!b.refuse?.(k)) disk.ls.set(k, String(v)); },
    removeItem: k => disk.ls.delete(k), key: i => [...disk.ls.keys()][i] ?? null, get length() { return disk.ls.size; } };
  // With app.js's device lock installed (withApp), every event goes through its dispatcher wrapper.
  const deliver = ev => { if (b.closed) return;
    const done = p => Promise.resolve(p).catch(e => errors.push('event: ' + (e?.stack || e)));
    if (b.app) return done(context.handleEvent(ev));
    if (ev.type === 'error') { context.e2eOnServerError(ev.message); return; }
    if (ev.type === 'vault_unlocked') return done(context.e2eOnVaultUnlocked(ev));
    if (ev.type === 'vault_error') return done(context.e2eOnVaultError(ev.message));
    done(context.e2eHandleEvent(ev)); };
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, structuredClone, localStorage,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.map(String).join(' ')) },
    currentUser: user, getNick: () => user, _isServiceNick: () => false, _dmTarget: n => n,
    networks: [{ config: { id: NET, nick: user }, connected: true, nick: user }],
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; }, clearTimeout,
    sysMsg: (_cid, _target, text) => notices.push(text), showToast: text => notices.push('toast: ' + text),
    encryptionDeviceLocked: () => b.devLocked,
    wsend: frame => { if (b.closed || b.drop?.(frame)) return false; frames.push(frame); Promise.resolve().then(() => server.handle(frame, deliver)); return true; },
  });
  context.window = context;
  context.__idb = disk.idb; context.__b = b;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [], id = key => JSON.stringify(key);
    const store = {
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(id(key)); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(id(key), value)); },
      delete(key) { queue.push(() => __idb.delete(id(key))); },
      transaction: { abort() { throw new Error('aborted'); } },
    };
    const req = fn(store);
    while (queue.length) queue.shift()();
    return req?.result;
  };
  _e2eSys = (_t, text) => __b.notices.push(text);
  e2eSysMsg = (_t, text) => __b.notices.push(text);
  _e2eToast = text => __b.notices.push('toast: ' + text);
  _e2eStatusTarget = () => 'status';
  updateE2EIndicator = () => {};
  _e2eWs = async (msg, stillPending) => (stillPending && !stillPending()) ? false : wsend(typeof _e2eNamed === 'function' ? _e2eNamed(msg) : msg) !== false;
  _e2eIdentityDialog = async msg => { const a = __b.answerDialogs.shift(); return a === null ? null : !!a; };
  _e2ePrompt = async (message, value) => {
    __b.prompts.push(message);
    if (/Copy this E2E recovery code/.test(message)) { __b.shownCode = value; return value; }
    if (/Paste your saved E2E recovery code/.test(message)) return __b.shownCode;
    if (/Enter your (E2E )?recovery code/.test(message)) return __b.code;
    if (/vault passphrase/.test(message)) return __b.vaultAnswer;
    return null;
  };`);
  server.clients.add(deliver);
  Object.assign(b, { context, run, E2E: context.E2E });
  b.vaultUnlock = async () => { context.__ev = { vault_verified: true, e2e_migrated: server.keyring.migrated };
    await run('e2eOnVaultUnlocked(__ev)'); await run('E2E._bootChain'); };
  b.unlock = async () => { await run('_e2eRunInteractive(null)'); await run('E2E._bootChain'); await settle(b); };
  b.signIn = async () => { await b.vaultUnlock(); if (!b.E2E.keyReady) await b.unlock(); else await settle(b); return b; };
  b.reconnect = async () => { await run('e2eOnSocketAuthed()'); await b.vaultUnlock(); await settle(b); };
  b.close = () => { b.closed = true; server.clients.delete(deliver); };
  b.said = re => notices.some(n => re.test(n));
  b.ready = () => b.E2E._bootPhase === 'ready' && b.E2E.keyReady && b.E2E.identityReady;
  b.pin = () => disk.idb.get(JSON.stringify('pin:' + USER));
  b.saved = () => disk.idb.get(JSON.stringify('m:' + USER));
  return b;
}
async function settle(b) {
  for (let i = 0; i < 60; i++) {
    await sleep(5);
    if (!b.E2E._stateSaving && !b.E2E._booting) { await sleep(5); if (!b.E2E._stateSaving && !b.E2E._booting) return; }
  }
}
const settingsRead = m => m.type === 'e2e_load_session' && m.partner === '__state__';
const lockedForGood = b => b.E2E._lockReason === 'continuity';

// A fully upgraded account (marked keyring, settings with `mig` and a date), contact bob.
async function account() {
  const me = await makeIdentity(), bob = await makeIdentity(), master = rand(32), code = newCode();
  const state = { v: 1, seq: 7, idfp: me.idfp, mig: 1, at: Math.floor(Date.now() / 1000) - 3600,
    trust: { bob: { fp: bob.fp, ver: true, t: 1, n: 2 } }, dm: { bob: { on: 1, n: 1 } }, ch: {} };
  const keyring = await tools._e2eWrapKeyring(master.slice(), null, code, USER, true);
  const server = makeServer({ keyring: { blob: keyring, migrated: true }, identity: await sealV3(master, 'identity', me.json),
    sessions: new Map([['__state__', await sealV3(master, sess('__state__'), state)], ['bob', await sealV3(master, sess('bob'), makeSession(12))]]) });
  return { me, bob, master, code, keyring, state, server };
}
// A browser of the account that remembers encryption (signed in once with the code).
async function rememberingBrowser(a) {
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  assert.equal(await b.run('e2eSetRememberDevice(true)'), true, b.notices.slice(-3).join(' | '));
  assert.equal(b.saved()?.v, 4);
  return b;
}
// The same browser after a reload, opening by itself (no code: nobody types one).
async function reload(b, opts = {}) {
  b.close();
  const again = browser(b.server, { disk: b.disk, ...opts });
  return again;
}

function appFn(name) {
  const m = new RegExp(`(?:^|\\n)((?:async )?function ${name}\\s*\\()`).exec(APP);
  if (!m) throw new Error(`function ${name} not found in static/app.js`);
  const start = m.index + m[0].indexOf(m[1]);
  let depth = 0;
  for (let i = APP.indexOf('{', APP.indexOf(')', start)); i < APP.length; i++) {
    if (APP[i] === '{') depth++;
    else if (APP[i] === '}' && --depth === 0) return APP.slice(start, i + 1);
  }
  throw new Error(`could not brace-match ${name}`);
}
const hasFn = name => new RegExp(`(?:^|\\n)(?:async )?function ${name}\\s*\\(`).test(APP);
// app.js's device lock inside the browser's page: the lock flag, the unlock screen (doUnlock),
// _deviceUnlock and the dispatcher wrapper that lets only the proven answer unlock the device.
// The rest of the page is a stand-in. `lockNow()` is what app.js _deviceLockNow does for E2E.
function withApp(b) {
  const consts = [...APP.matchAll(/^const (_DEV\w*_KEY)='([^']+)';/gm)].map(m => `var ${m[1]} = '${m[2]}';`).join('\n');
  b.run(`var __field = { value: '', textContent: '', style: {}, classList: { contains: () => false, add() {}, remove() {} } };
    var document = { getElementById: () => __field, body: { classList: { add() {}, remove() {} } } }, location = { host: 'chat.example.org' };
    var _httpAcked = () => true, insecureTransport = () => false, _vaultUnlockForEncryption = false;
    var _deviceLocked = false, _devUnlockPending = 0, _devLockMins = 0, _vaultWeakTyped = '', _httpUnlockWarned = false;
    var _swDeviceLock = () => {}, renderSidebar = () => {}, renderChat = () => {}, updateTopbar = () => {};
    var tweetVaultUnlocked = () => {}, resetVaultAutoLock = () => {};
    var _deviceLockNow = () => { _deviceLocked = true; };
    window._appShown = true;
    ${consts}`);
  for (const name of ['_devLockFlag', 'encryptionDeviceLocked', '_devUnlocking', '_devUnlockClear', '_devUnlockAbandoned', '_deviceUnlock', 'doUnlock'])
    if (hasFn(name)) b.run(appFn(name));
  const open = "if(typeof handleEvent==='function'){";
  const start = APP.indexOf(open + '\n  const _hev=handleEvent;');
  assert.ok(start >= 0, 'the dispatcher wrapper of app.js');
  let depth = 0, end = -1;
  for (let i = start + open.length - 1; i < APP.length; i++) {
    if (APP[i] === '{') depth++;
    else if (APP[i] === '}' && --depth === 0) { end = i + 1; break; }
  }
  b.run(`var handleEvent = function (ev) {
    if (ev.type === 'vault_unlocked') return e2eOnVaultUnlocked(ev);
    if (ev.type === 'vault_error') return e2eOnVaultError(ev.message);
    if (ev.type === 'error') { e2eOnServerError(ev.message); return; }
    return e2eHandleEvent(ev);
  };`);
  b.run(APP.slice(start, end));
  b.run(`function __lockNow() { try { localStorage.setItem(_DEVLOCK_KEY, 'm5'); } catch (_) {} _deviceLocked = true; return e2eOnVaultLocked({ deviceOnly: true }); }`);
  b.app = true;
  b.lockNow = async () => { await b.run('__lockNow()'); await settle(b); await sleep(20); };
  b.doUnlock = pass => { b.run(`__field.value = ${JSON.stringify(pass)}`); return b.run('doUnlock()'); };
  b.locked = () => b.run('encryptionDeviceLocked()');
  return b;
}
const idbFails = b => b.run(`var __origIdbOp = _e2eIdbOp; _e2eIdbOp = async () => { throw Object.assign(new Error('Connection to Indexed Database server lost'), { name: 'UnknownError' }); };`);
const idbBack = b => b.run('_e2eIdbOp = __origIdbOp;');
const opened = b => b.ready() && b.E2E._openedFromRemembered === true;
const misleading = b => b.notices.filter(n => /Could not reach the server|reload to try again/.test(n));
const vaultAsks = b => b.prompts.filter(p => /vault passphrase/.test(p));
const codeAsks = b => b.prompts.filter(p => /recovery code/.test(p) && !/vault passphrase/.test(p));

// ═══ R1: a lock sent by another session ══════════════════════════════════════════════════
test('K2-R1: a browser locked by another session is told so, asks for the vault passphrase and opens again by itself', async () => {
  const a = await account();
  const victim = await rememberingBrowser(a);
  const dev = victim.saved().dev;
  // Another session of the account (any page; the ids are in the device list), no vault.
  const other = browser(a.server, {});
  await other.run(`_e2eWs({ type: 'e2e_device_lock', id: ${JSON.stringify(dev)} })`); await sleep(10);
  assert.ok(a.server.locked.has(dev));
  // The owner sees it in the list of remembered browsers.
  context: {
    other.code = a.code; await other.signIn();
    const before = other.notices.length;
    other.context.__args = ['devices'];
    await other.run(`_e2eRunEncryptCommand(__args, ${JSON.stringify(NET)}, 'status', 'status')`);
    const shown = other.notices.slice(before).join('\n');
    assert.match(shown, new RegExp(`${dev.slice(0, 8)}.*locked: opens after your vault passphrase is entered on it`), shown);
  }
  // The victim reloads: the server answers "locked", the page asks for the vault passphrase.
  const v1 = withApp(await reload(victim));
  v1.vaultAnswer = 'vault passphrase for alice';
  await v1.vaultUnlock(); await settle(v1); await sleep(30); await settle(v1);
  assert.equal(vaultAsks(v1).length, 1, 'asked for the vault passphrase: ' + JSON.stringify(v1.prompts) + ' ' + JSON.stringify(v1.notices));
  assert.match(vaultAsks(v1)[0], /locked/);
  assert.deepEqual(plain(v1.frames.filter(f => f.type === 'unlock_vault')),
    [{ type: 'unlock_vault', passphrase: 'vault passphrase for alice', device: dev }], 'the unlock names this browser');
  assert.ok(!a.server.locked.has(dev), 'the server lifted the lock after the passphrase');
  assert.ok(await until(() => opened(v1), 2000), 'opened from the remembered key: ' + v1.notices.join(' | '));
  assert.deepEqual(codeAsks(v1), [], 'no recovery code');
  assert.deepEqual(misleading(v1), [], 'no "reload to try again"');
  // And the next load opens by itself as before.
  const v2 = await reload(v1);
  await v2.vaultUnlock(); await settle(v2);
  assert.ok(opened(v2) && v2.prompts.length === 0);
});

test('K2-R1: cancelled, the page names the lock and the way out; a wrong passphrase gives nothing; /encrypt unlock lifts it', async () => {
  const a = await account();
  const victim = await rememberingBrowser(a);
  const dev = victim.saved().dev;
  await browser(a.server, {}).run(`_e2eWs({ type: 'e2e_device_lock', id: ${JSON.stringify(dev)} })`); await sleep(10);
  const v = withApp(await reload(victim));
  v.vaultAnswer = null;                                    // the automatic question is cancelled
  await v.vaultUnlock(); await settle(v);
  assert.equal(vaultAsks(v).length, 1);
  assert.ok(!v.ready());
  assert.ok(v.said(/stays closed until your vault passphrase is entered on this browser.*\/encrypt unlock/), v.notices.join(' | '));
  assert.deepEqual(misleading(v), [], 'not "could not reach the server … reload"');
  // A reconnect does not ask again by itself (once per page).
  await v.reconnect();
  assert.equal(vaultAsks(v).length, 1, 'asked once per page');
  // Someone at the browser who does not know the passphrase gets nothing (FB2-3-3 holds).
  v.vaultAnswer = 'a wrong guess';
  await v.unlock(); await sleep(20); await settle(v);
  assert.ok(a.server.locked.has(dev), 'a wrong passphrase lifts nothing');
  assert.ok(!v.ready());
  const got = plain(await v.run(`_e2eOpenRemembered(${JSON.stringify(USER)}, __idb.get(JSON.stringify('m:${USER}')))`));
  assert.equal(got.status, 'locked', 'no secret');
  assert.match(vaultAsks(v).at(-1), /Cancel to use your recovery code/);
  // /encrypt unlock with the right passphrase.
  v.vaultAnswer = 'vault passphrase for alice';
  await v.unlock();
  assert.ok(await until(() => opened(v), 2000), v.notices.join(' | '));
  assert.ok(!a.server.locked.has(dev));
  assert.deepEqual(codeAsks(v), []);
});

// ═══ R2: an IndexedDB hiccup during the unlock ═══════════════════════════════════════════
test('K2-R2: an unlock while IndexedDB fails still names this browser (kept beside the lock flag) and opens by itself', async () => {
  const a = await account();
  const b = withApp(await rememberingBrowser(a));
  const dev = b.saved().dev;
  const asked = b.prompts.length;
  await b.lockNow();
  assert.ok(a.server.locked.has(dev), 'the server was told');
  idbFails(b);                                             // e.g. iOS right after the phone resumes
  await b.doUnlock('vault passphrase for alice');
  idbBack(b);
  const sent = plain(b.frames.filter(f => f.type === 'unlock_vault'));
  assert.deepEqual(sent, [{ type: 'unlock_vault', passphrase: 'vault passphrase for alice', device: dev }], 'names the id without IndexedDB');
  assert.ok(!a.server.locked.has(dev));
  assert.ok(await until(() => opened(b), 2000), 'opened from the remembered key: ' + b.notices.join(' | '));
  assert.equal(b.locked(), false);
  assert.deepEqual(b.prompts.slice(asked), [], 'no question at all');
  assert.equal(b.disk.ls.get('cryptirc_device_lock_dev'), undefined, 'the kept id goes with the lock');
});

// ═══ R3: a second tab reconnecting during the unlock ═════════════════════════════════════
test('K2-R3: a second tab that reconnects while the unlock is on its way does not lock the browser again', async () => {
  const a = await account();
  const A = withApp(await rememberingBrowser(a));
  const dev = A.saved().dev;
  const B = withApp(browser(a.server, { disk: A.disk }));    // a second tab of the same browser
  await A.lockNow();
  B.run('_deviceLocked = true');                            // the storage event locked it too
  assert.ok(a.server.locked.has(dev));
  a.server.holdUnlockReply = true;                          // the answer is still on its way
  await A.doUnlock('vault passphrase for alice'); await sleep(10);
  assert.ok(!a.server.locked.has(dev), 'lifted by the proven unlock');
  await B.run('e2eOnSocketAuthed()'); await sleep(30);       // B's socket signs in again meanwhile
  assert.deepEqual(B.frames.filter(f => f.type === 'e2e_device_lock'), [], 'B does not tell "locked" again');
  assert.ok(!a.server.locked.has(dev));
  a.server.holdUnlockReply = false; a.server.heldReplies.splice(0).forEach(f => f());
  assert.ok(await until(() => opened(A), 2000), A.notices.join(' | '));
  assert.deepEqual(misleading(A), []);
  // B's own lock screen is still up; once the flag is gone its reconnects tell nothing.
  await B.run('e2eOnSocketAuthed()'); await sleep(30);
  assert.ok(!a.server.locked.has(dev));
});

// ═══ K-R3 (info items) ═══════════════════════════════════════════════════════════════════
test('K2: an unlock whose answer was lost before a reconnect no longer keeps the lock from being told again', async () => {
  const a = await account();
  const b = withApp(await rememberingBrowser(a));
  const dev = b.saved().dev;
  await b.lockNow();
  a.server.holdUnlockReply = true;
  await b.doUnlock('vault passphrase for alice'); await sleep(10);
  assert.ok(!a.server.locked.has(dev), 'the server lifted it');
  a.server.heldReplies.length = 0; a.server.holdUnlockReply = false;   // the answer is lost with the socket
  await b.run('e2eOnSocketAuthed()'); await sleep(30);                 // a fast reconnect, screen still locked
  assert.equal(b.locked(), true);
  assert.ok(a.server.locked.has(dev), 'the still-locked browser is locked on the server again');
  // The owner types the passphrase again: opens as usual.
  await b.doUnlock('vault passphrase for alice');
  assert.ok(await until(() => opened(b), 2000), b.notices.join(' | '));
  assert.ok(!a.server.locked.has(dev));
});

test('K2: the lock is told straight away, not behind the paced E2E queue, and also when the lock flag cannot be stored', async () => {
  const a = await account();
  const b = withApp(await rememberingBrowser(a));
  const dev = b.saved().dev;
  b.run('_e2eWs = () => new Promise(() => {});');          // a backed-up E2E queue
  b.refuse = k => k === 'cryptirc_device_locked';          // and a full storage
  await b.lockNow();
  assert.equal(b.disk.ls.get('cryptirc_device_locked'), undefined);
  assert.deepEqual(plain(b.frames.filter(f => f.type === 'e2e_device_lock')), [{ type: 'e2e_device_lock', id: dev }]);
  assert.ok(a.server.locked.has(dev));
  b.refuse = null;
  await b.doUnlock('vault passphrase for alice');
  assert.deepEqual(plain(b.frames.filter(f => f.type === 'unlock_vault')).map(f => f.device), [dev]);
  assert.ok(!a.server.locked.has(dev));
});

test('K2: the passphrase leaves the field before the id is looked up; a second press sends nothing more', async () => {
  const a = await account();
  const b = withApp(await rememberingBrowser(a));
  b.run(`var __slowIdbOp = _e2eIdbOp; _e2eIdbOp = async (...args) => { await new Promise(r => setTimeout(r, 200)); return __slowIdbOp(...args); };`);
  b.run(`__field.value = 'vault passphrase for alice'`);
  const first = b.run('doUnlock()');
  assert.equal(b.run('__field.value'), '', 'not left in the field during the wait');
  await b.run('doUnlock()');                               // pressed again
  await first;
  assert.equal(b.frames.filter(f => f.type === 'unlock_vault').length, 1);
});

// ═══ What K's fix protects, and what must keep working ═══════════════════════════════════
test('K2: a normal device lock and unlock still opens by itself; the lock flag removed by hand gives no secret without the passphrase', async () => {
  const a = await account();
  const b = withApp(await rememberingBrowser(a));
  const dev = b.saved().dev;
  const asked = b.prompts.length;
  await b.lockNow();
  await b.doUnlock('vault passphrase for alice');
  assert.ok(await until(() => opened(b), 2000), b.notices.join(' | '));
  assert.deepEqual(b.prompts.slice(asked), [], 'no question after the device unlock');
  // Locked again; someone at the browser removes the flag by hand and reloads.
  await b.lockNow();
  assert.ok(a.server.locked.has(dev));
  b.disk.ls.delete('cryptirc_device_locked');
  const x = withApp(await reload(b));
  x.vaultAnswer = 'a guess';
  await x.vaultUnlock(); await settle(x); await sleep(20);
  assert.ok(!x.ready());
  assert.ok(a.server.locked.has(dev), 'still locked');
  assert.equal(plain(await x.run(`_e2eOpenRemembered(${JSON.stringify(USER)}, __idb.get(JSON.stringify('m:${USER}')))`)).status, 'locked');
  // A 0.5.49-style page reads the same answer as "try again" (it has `error`).
  const answer = await x.run(`_e2eReq({ type: 'e2e_device_secret', id: ${JSON.stringify(dev)} }, 'e2e_device_secret', 6000, ev => ev.id === ${JSON.stringify(dev)}, 0)`);
  assert.equal(answer.error, true); assert.equal(answer.ok, false); assert.equal(answer.secret, undefined);
});
