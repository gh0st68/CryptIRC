// Round 2 review C fixes (REVIEW-R2-C.md): the shared-key send hold (DSE-4-2), /encrypt scope
// (DSE-4-5) and server-enforced revocation of remembered browsers (DSE-3-2).
//   H-1  this account's own nicks (any connection, current or recent) never release a hold;
//        the limit (a removed member working with the server) is stated where users read.
//        (A hold is released by a member's message only for a key whose record carries the
//        mark of group H, scripts/test-e2e-fbl-H.mjs; the H-1 tests use such keys.)
//   M-1  after /encrypt scope the other connections hold the channel ("key missing"), never clear.
//   M-2  a revocation locks every tab that opened from that saved key.
//   L-1  the raw master key is held encrypted (zeroed) while remembering waits for the server.
//   L-3  only an explicitly revoked id deletes the saved copy ("unknown" keeps it).
//   L-4  a browser that ran "forget all others" can still upgrade its own old-format key.
//   L-5  a new id with no copy, and a forget the server never confirmed, leave the list.
//   L-6  the remaining limits are documented.
// L-2 and the server side of L-3 are Rust tests in src/e2e_devices.rs.
// No servers, no browser: static/e2e.js runs in node vm contexts.
// Usage: node scripts/test-e2e-r2fx-C.mjs      (E2E_JS=<path> runs it against another e2e.js)
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const repoFile = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const SLOT = `@${NET}:#ops`;
const sha = s => createHash('sha256').update(s).digest('hex');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }

// ── Shared-key fixtures (as scripts/test-e2e-r2-G.mjs) ───────────────────────────────
function keyServer() {
  const slots = new Map();
  const devices = [];
  const deliver = (device, ev) => setTimeout(() => device.run('e2eHandleEvent(__ev)', ev).catch(() => {}), 0);
  return {
    slots, devices,
    frame(device, msg) {
      if (msg.type === 'e2e_load_channel_key') {
        if (msg.req) deliver(device, { type:'e2e_channel_key', channel:msg.channel, blob:slots.get(msg.channel) || '', req:msg.req });
      } else if (msg.type === 'e2e_store_channel_key') {
        const current = slots.get(msg.channel) || '';
        if (typeof msg.expect === 'string' && current !== msg.blob &&
            !(current ? sha(current) === msg.expect : msg.expect === '')) {
          if (msg.req) deliver(device, { type:'e2e_channel_key_stored', channel:msg.channel, req:msg.req, ok:false, conflict:current });
          return;
        }
        slots.set(msg.channel, msg.blob);
        if (msg.req) deliver(device, { type:'e2e_channel_key_stored', channel:msg.channel, req:msg.req, ok:true });
        for (const d of devices) deliver(d, { type:'e2e_channel_key', channel:msg.channel, blob:msg.blob });
      } else if (msg.type === 'e2e_list_channel_keys') {
        deliver(device, { type:'e2e_channel_list', channels:[...slots.keys()], disabled_channels:[], req:msg.req });
      } else if (msg.type === 'e2e_delete_channel_key') {
        slots.delete(msg.channel);
        deliver(device, { type:'e2e_key_deleted', req:msg.req, ok:true });
        for (const d of devices) deliver(d, { type:'e2e_channel_list', channels:[...slots.keys()], disabled_channels:[] });
      }
    },
  };
}
// `upgraded`: the page knows the account's storage as being in the final format (_e2eBoot
// sets this), so the keys it makes get group H's mark.
async function chatBrowser(server, master, { store = new Map(), nicks = ['alice', 'alice'], upgraded = false } = {}) {
  const notices = [], asked = [];
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const networks = [
    { config:{ id:NET, server:'irc.home.net', port:6697, label:'Home', nick:'alice' }, network_name:'HomeNet', nick:nicks[0], connected:true },
    { config:{ id:NET2, server:'irc2.home.net', port:6697, label:'Home 2', nick:'alice' }, network_name:'HomeNet', nick:nicks[1], connected:true },
  ];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto, structuredClone,
    currentUser: 'alice', setTimeout, clearTimeout,
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: '#ops' },
    networks, ws: {}, _wsReady: () => true,
    _isServiceNick: () => false, _dmTarget: n => n, getNick: cid => networks.find(n => n.config.id === cid)?.nick || 'alice',
    confirm: msg => { asked.push(msg); return self.confirmAnswer; },
    sysMsg: (...args) => notices.push(args.join(' | ')),
  });
  context.window = context;
  const self = { context, notices, asked, store, networks, confirmAnswer: true };
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(engine);
  self.run(`const __seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted');`);
  context.__master = master;
  context.__state = { v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} };
  self.run(`E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready"; E2E._migrated = ${!!upgraded}; E2E._fullyUpgraded = ${!!upgraded};`);
  server.devices.push(self);
  return self;
}
const masterKey = () => webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
async function rotate(d, slot = SLOT) {
  return d.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    await storeChannelKey(${JSON.stringify(slot)}, key, keyB64); return _e2ePskIds.get(key); })()`);
}
const sendState = (d, target = '#ops', cid = NET) => JSON.parse(d.run(`JSON.stringify(e2eTargetState(${JSON.stringify(target)}, { conn_id:${JSON.stringify(cid)} }))`));
const deliverKey = (d, slot, blob) => d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:slot, blob });
const seal = (d, text, from, slot = SLOT, cid = NET) =>
  d.run(`channelEncrypt(${JSON.stringify(slot)}, __ev, ${JSON.stringify(from)}, false, ${JSON.stringify(cid)})`, text);
const receive = (d, from, wire, cid = NET) => d.run(`e2eDecryptIncoming(__ev[0], '#ops', __ev[1], { conn_id:__ev[2], live:true, kind:'Privmsg' })`,
  [from, wire, cid]).then(r => r.plaintext);
const encryptOut = (d, cid = NET) => d.run(`e2eEncryptOutgoing('#ops', 'hello', ${JSON.stringify(cid)}, {}).then(w => typeof w === 'string' ? 'wire' : w === null ? 'plain' : 'blocked')`);
const words = d => d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[__ev]))).join(' '))()`, SLOT);

// The laptop made the key; a new browser of the account got it only from the server (held).
// `marked` (default): a key with group H's mark, the kind a member's message releases;
// false: a key as every earlier version made it, which no message releases (FBL-4-3).
async function heldBrowser({ marked = true, ...opts } = {}) {
  const server = keyServer(), master = await masterKey();
  const laptop = await chatBrowser(server, master, { upgraded:marked });
  await rotate(laptop);
  await settle();
  const fresh = await chatBrowser(server, master, { ...opts, upgraded:marked });
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'held');
  return { server, master, laptop, fresh };
}

// ── H-1 ──────────────────────────────────────────────────────────────────────────────
test('H-1: a message from this account\'s nick on ANOTHER connection never releases the hold', async () => {
  const { laptop, fresh } = await heldBrowser({ nicks:['alice', 'alice_'] });
  // The account's NET2 connection (nick alice_, maybe kept on an old key too) writes now.
  const wire = await seal(laptop, 'from my other connection', 'alice_');
  assert.equal(await receive(fresh, 'alice_', wire), 'from my other connection', 'reading works');
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'still held: alice_ is this account');
  assert.equal(await encryptOut(fresh), 'blocked');
  // Case and IRC case mapping do not get around it.
  const wire2 = await seal(laptop, 'again', 'ALICE_');
  await receive(fresh, 'ALICE_', wire2);
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed');
  // (The same key is released by someone who is not this account: the rule above is what held it.)
  await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.equal(sendState(fresh).mode, 'psk');
});

test('H-1: a nick this account used recently (renamed since) never releases the hold either', async () => {
  const { laptop, fresh } = await heldBrowser({ nicks:['alice', 'alice_old'] });
  // app.js reports a nick change of this account's own (irc_nick, nickSelf).
  fresh.run(`e2eNoteOwnNick('alice_old', 'alice2')`);
  fresh.networks[1].nick = 'alice2';
  const wire = await seal(laptop, 'stale tab of mine', 'alice_old');
  assert.equal(await receive(fresh, 'alice_old', wire), 'stale tab of mine');
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'still held: alice_old was this account\'s nick');
  // Remembered on this browser (a reload keeps it).
  assert.match(fresh.store.get('cryptirc_e2e_own_nicks_alice') || '', /alice_old/);
  // The configured nick of a connection counts too (alice, while a fallback nick is in use here).
  fresh.networks[0].nick = 'alice_away';
  const wire2 = await seal(laptop, 'configured nick', 'alice');
  await receive(fresh, 'alice', wire2);
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed');
  assert.match(repoFile('static/app.js'), /if\(nickSelf&&typeof e2eNoteOwnNick==='function'\) e2eNoteOwnNick\(ev\.old,ev\.new\);/);
});

// H-1 (as in 0.5.49, for a key with group H's mark): another member still releases it, and
// the limit is stated where users and operators read.
test('H-1: another member still releases a key with the mark, and the limit is stated where users and operators read', async () => {
  const { laptop, fresh } = await heldBrowser({ nicks:['alice', 'alice_'] });
  assert.equal(await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob')), 'hi');
  assert.equal(sendState(fresh).mode, 'psk', 'a live message from bob (not this account) releases the hold');
  assert.equal(await encryptOut(fresh), 'wire');
  // The Send anyway dialog (the hold's "why"), /encrypt help, runbook.
  const { fresh: other } = await heldBrowser();
  other.confirmAnswer = false;
  await other.run(`e2ePskSendAnyway('#ops', ${JSON.stringify(NET)})`);
  assert.match(other.asked.at(-1) || '', /A member's message shows that the key is in use, not that it is the newest key: after a key change, a removed member working with the server, or a member who has not added the new key yet, can still write with the old one/);
  assert.match(other.asked.at(-1), /add the key code a member gives you \(\/encrypt add\) or rotate the key/);
  other.run(`handleEncryptCommand(['help'], ${JSON.stringify(NET)}, '#ops')`);
  assert.ok(other.notices.some(n => /removed member working with the server, or a member still on the/.test(n)), '/encrypt help');
  assert.match(repoFile('docs/AUDIT-RUNBOOK.md'), /a fresh live message from another member that opens with the key also releases it/);
});

// FBL-4-3: for a key WITHOUT the mark (every key from before group H's version) a live
// message from another member does not release the hold. Whoever knows the key can write
// it, and for a key the server could once read that is the server alone. Only the user's
// choice releases it.
test('FBL-4-3: another member\'s live message does not release a key without the mark, and the reason is stated where users and operators read', async () => {
  const { laptop, fresh } = await heldBrowser({ nicks:['alice', 'alice_'], marked:false });
  assert.equal(await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob')), 'hi', 'reading works');
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'a live message from bob does not release the hold');
  assert.equal(await encryptOut(fresh), 'blocked');
  // The Send anyway dialog (the hold's "why"), /encrypt help, runbook.
  const { fresh: other } = await heldBrowser({ marked:false });
  other.confirmAnswer = false;
  await other.run(`e2ePskSendAnyway('#ops', ${JSON.stringify(NET)})`);
  assert.match(other.asked.at(-1) || '', /Messages that open with this key do not settle it: anyone who knows the key can write them/);
  assert.match(other.asked.at(-1), /\/encrypt add\), or rotate the key/);
  other.run(`handleEncryptCommand(['help'], ${JSON.stringify(NET)}, '#ops')`);
  assert.ok(other.notices.some(n => /messages from others do not start it/.test(n)), '/encrypt help');
  assert.match(repoFile('docs/AUDIT-RUNBOOK.md'), /for a key without the mark no message does/);
});

// ── M-1 ──────────────────────────────────────────────────────────────────────────────
test('M-1: after /encrypt scope the other connection holds the channel, never sends it in clear', async () => {
  const server = keyServer(), master = await masterKey();
  const d = await chatBrowser(server, master);
  await rotate(d, '#ops');                               // an older any-connection key
  await settle();
  assert.equal(sendState(d, '#ops', NET2).mode, 'psk');
  await d.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.match(d.asked[0], /Your other connections stop using it for #ops\. They never send there unencrypted/);
  assert.match(d.asked[0], /\/encrypt add adds it there/);
  assert.deepEqual([...server.slots.keys()], [SLOT]);
  assert.equal(sendState(d).mode, 'psk', 'this connection keeps the key');
  const there = sendState(d, '#ops', NET2);
  assert.equal(there.mode, 'blocked', 'NET2 is held');
  assert.match(there.reason, /its key is missing on this connection.*add the key code here \(\/encrypt add\)/);
  assert.equal(await encryptOut(d, NET2), 'blocked', 'nothing goes out in clear on NET2');
  assert.ok(d.notices.some(n => /On your other connections, messages to #ops wait until you add the key code there \(\/encrypt add\)/.test(n)));
  // A reload of this browser (hints only, still locked) holds it as well.
  d.run('E2E.keyReady = false; E2E._krReceived = true;');
  assert.equal(sendState(d, '#ops', NET2).mode, 'blocked', 'locked page: still held');
  d.run('E2E.keyReady = true;');
  // Or the user turns it off there, on purpose (the existing per-connection opt-out).
  const server2 = keyServer(), d2 = await chatBrowser(server2, await masterKey());
  server2.frame = ((frame) => (dev, msg) => {
    if (msg.type === 'e2e_delete_channel_key' && msg.scoped_off) {
      setTimeout(() => dev.run('e2eHandleEvent(__ev)', { type:'e2e_key_deleted', req:msg.req, ok:true }), 0); return;
    }
    frame(dev, msg);
  })(server2.frame);
  await rotate(d2, '#ops');
  await settle();
  await d2.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.equal(sendState(d2, '#ops', NET2).mode, 'blocked');
  await d2.run(`handleEncryptCommand(['off'], ${JSON.stringify(NET2)}, '#ops')`);
  await settle();
  assert.equal(await encryptOut(d2, NET2), 'plain', '/encrypt off there sends normally there');
  assert.equal(sendState(d2).mode, 'psk', 'this connection keeps its key');
  // Adding the key code there makes NET2 encrypt again, with its own copy.
  const code = await d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[__ev]))).join(' '))()`, SLOT);
  await d.run(`handleEncryptCommand(['add', ...__ev.split(' ')], ${JSON.stringify(NET2)}, '#ops')`, code);
  await settle();
  assert.equal(sendState(d, '#ops', NET2).mode, 'psk', 'NET2 encrypts with its own copy');
  assert.equal(await encryptOut(d, NET2), 'wire');
});

// ── Remembered-browser fixtures (as scripts/test-e2e-r2-H.mjs) ───────────────────────
const USER = 'alice';
const CODE = 'A'.repeat(43);
const b64 = bytes => Buffer.from(bytes).toString('base64');
function devServer() {
  const listed = new Map(), revoked = new Set();
  return {
    listed, revoked, down: false, revokedAll: false, unknown: false, asked: [],
    register(id, legacy) {
      if (revoked.has(id) || (legacy && this.revokedAll && !listed.has(id))) return { ok: false };
      if (!listed.has(id)) listed.set(id, b64(webcrypto.getRandomValues(new Uint8Array(32))));
      return { ok: true, secret: listed.get(id) };
    },
    secret(id) {
      if (this.down) return null;
      if (this.unknown) return { ok: false, unknown: true };
      return listed.has(id) ? { ok: true, secret: listed.get(id) } : revoked.has(id) ? { ok: false } : { ok: false, unknown: true };
    },
    revoke(id) { listed.delete(id); revoked.add(id); },
    revokeAll(keep) { for (const id of [...listed.keys()]) if (id !== keep) this.revoke(id); this.revokedAll = true; },
  };
}
async function tab({ idb = new Map(), server = devServer(), store = new Map(), shared = null } = {}) {
  const notices = [], prompts = [], ws = [];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, Uint8Array,
    localStorage: { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) },
    currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => USER, wsend: () => true,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  Object.assign(context, { __idb: idb, __notices: notices, __prompts: prompts, __ws: ws, __server: server });
  run(`_e2eIdbOp = async (_mode, fn) => {
    if (globalThis.__idbFail) throw new Error('storage');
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
  _e2eDevSessWipe = async () => {};
  _e2eWs = async m => { __ws.push(m); return true; };
  globalThis.__code = ${JSON.stringify(CODE)};
  globalThis.__socketDown = false;
  _e2ePrompt = async (text) => { __prompts.push(text); return __code; };
  _e2eReq = async (msg, type, _t, match) => {
    __server.asked.push(msg);
    if (msg.type === 'e2e_load_keyring') return { type: 'e2e_keyring', blob: __kr, migrated: true };
    if (msg.type === 'e2e_device_register') { const r = __server.register(msg.id, msg.legacy); return r && { type: 'e2e_device_status', id: msg.id, ...r }; }
    if (msg.type === 'e2e_device_secret') { const r = __server.secret(msg.id); return r && { type: 'e2e_device_secret', id: msg.id, ...r }; }
    if (msg.type === 'e2e_device_revoke') {
      if (__socketDown) return null;
      if (msg.id) __server.revoke(msg.id); else __server.revokeAll(msg.keep);
      const ev = { type, id: msg.id, keep: msg.keep, count: 1 }; return !match || match(ev) ? ev : null;
    }
    return null;
  };
  _e2eDev = () => ({ st: '', seq: 0 });`);
  const t = { run, context, idb, notices, prompts, ws, server, store };
  if (shared) {
    Object.assign(t, { master: shared.master, kr: shared.kr, pin: shared.pin, masterKey: shared.masterKey });
    context.__kr = shared.kr;
    return t;
  }
  const master = webcrypto.getRandomValues(new Uint8Array(32));
  context.__master = master;
  const kr = await run(`_e2eWrapKeyring(new Uint8Array(__master), null, __code, '${USER}')`);
  context.__kr = kr;
  const pin = await run(`_e2eKeyringPin(__kr)`);
  idb.set('pin:' + USER, { ...pin, previous: false });
  const masterKey = await run(`_e2eImportAesKey(new Uint8Array(__master))`);
  return Object.assign(t, { master: new Uint8Array(master), kr, pin, masterKey });
}
// Another tab of the same browser: same IndexedDB, localStorage and server.
const sameBrowser = f => tab({ idb: f.idb, server: f.server, store: f.store, shared: f });
function ready(f) {
  f.context.__mk = f.masterKey;
  f.run(`E2E._vaultUp = true; E2E.keyReady = true; E2E._bootPhase = 'ready'; E2E._resyncPending = false;
    E2E.e2eEncKey = __mk; E2E._rememberPin = ${JSON.stringify(f.pin.digest)}; E2E._lockReason = null;`);
}
function reload(f) {
  f.run(`E2E.keyReady = false; E2E._bootPhase = 'loading'; E2E.e2eEncKey = null; E2E._rememberPin = null; E2E._lockReason = null;
    E2E._openedFromRemembered = false; E2E._openedFromRememberedDev = null; E2E._rememberUpgradeNoted = false; E2E._coldRemembered = null;`);
  f.prompts.length = 0; f.notices.length = 0;
}
const open = (f, interactive) => f.run(`_e2eOpenKeys({ blob: __kr, migrated: true }, '${USER}', E2E._lockGen, null, ${interactive})`);
async function remember(f) {
  ready(f);
  assert.equal(await f.run('e2eSetRememberDevice(true)'), true);
  return f.idb.get('m:' + USER);
}
async function openFromSaved(t) {
  reload(t);
  const opened = await open(t, false);
  assert.ok(opened, 'opens from the saved key');
  t.context.__mk = opened.keys.k;
  t.run(`E2E.e2eEncKey = __mk; E2E.keyReady = true; E2E._bootPhase = 'ready'; E2E._vaultUp = true;`);
  return opened;
}
// Every Uint8Array reachable from `v` (depth-limited).
function bytesIn(v, out = [], seen = new Set(), depth = 0) {
  if (!v || typeof v !== 'object' || seen.has(v) || depth > 6) return out;
  seen.add(v);
  if (ArrayBuffer.isView(v)) { out.push(new Uint8Array(v.buffer, v.byteOffset, v.byteLength)); return out; }
  for (const k of Object.keys(v)) bytesIn(v[k], out, seen, depth + 1);
  return out;
}
const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ── M-2 ──────────────────────────────────────────────────────────────────────────────
test('M-2: a revocation locks EVERY tab that opened from the saved key, and drops the cached secret', async () => {
  const f = await tab();
  const rec = await remember(f);
  const t2 = await sameBrowser(f);
  for (const t of [f, t2]) await openFromSaved(t);
  // Both tabs did a cold check meanwhile (one cached answer each, for 60 s).
  for (const t of [f, t2]) assert.ok(await t.run(`_e2eRememberedDeviceKey('${USER}')`));
  f.server.revoke(rec.dev);
  // Every session gets e2e_device_revoked; only the first tab finds the copy to delete.
  await f.run(`_e2eOnDeviceRevoked({ id: ${JSON.stringify(rec.dev)}, count: 1 })`);
  await t2.run(`_e2eOnDeviceRevoked({ id: ${JSON.stringify(rec.dev)}, count: 1 })`);
  assert.deepEqual([f, t2].map(t => t.run('E2E.keyReady')), [false, false], 'both tabs are locked');
  assert.deepEqual([f, t2].map(t => t.run('E2E._bootPhase')), ['locked', 'locked']);
  assert.deepEqual([f, t2].map(t => t.run('E2E._coldRemembered')), [null, null], 'no cached key or secret is reused');
  assert.ok(t2.notices.some(n => /no longer remembers encrypted chats/.test(n)), 'the second tab says why');
  for (const t of [f, t2]) assert.equal(await t.run(`_e2eRememberedDeviceKey('${USER}')`), null);
});

test('M-2: tabs that did not open from that key, or a forget made in this browser, are not locked', async () => {
  const f = await tab();
  const rec = await remember(f);
  const t2 = await sameBrowser(f);
  await openFromSaved(t2);
  // Another browser's id is revoked: nothing happens here.
  await t2.run(`_e2eOnDeviceRevoked({ id: 'oooooooooooooooooooooo', count: 1 })`);
  assert.equal(t2.run('E2E.keyReady'), true);
  // "Forget encryption on other browsers" run elsewhere, keeping this browser: kept.
  await t2.run(`_e2eOnDeviceRevoked({ keep: ${JSON.stringify(rec.dev)}, count: 2 })`);
  assert.equal(t2.run('E2E.keyReady'), true);
  // "Forget saved encryption key" in tab 1 (its own choice): tab 2 stays open, quietly, as before.
  ready(f);
  assert.equal(await f.run('e2eSetRememberDevice(false)'), true);
  await f.run(`_e2eOnDeviceRevoked({ id: ${JSON.stringify(rec.dev)}, count: 1 })`);
  await t2.run(`_e2eOnDeviceRevoked({ id: ${JSON.stringify(rec.dev)}, count: 1 })`);
  assert.equal(f.run('E2E.keyReady'), true);
  assert.equal(t2.run('E2E.keyReady'), true, 'a forget made in this browser locks no tab of it');
  assert.ok(!t2.notices.some(n => /no longer remembers/.test(n)));
  // A re-sync (the key already in memory) keeps what the page opened from.
  const g = await tab();
  const r2 = await remember(g);
  await openFromSaved(g);
  assert.ok(await open(g, false), 're-sync');
  assert.equal(g.run('E2E._openedFromRememberedDev'), r2.dev);
  g.server.revoke(r2.dev);
  await g.run(`_e2eOnDeviceRevoked({ id: ${JSON.stringify(r2.dev)}, count: 1 })`);
  assert.equal(g.run('E2E.keyReady'), false, 'still locked by a revocation after a re-sync');
});

// ── L-1 ──────────────────────────────────────────────────────────────────────────────
test('L-1: the raw master key is not kept in memory while remembering waits for the server', async () => {
  // Old-format upgrade: the boot gets what it needs to remember again, but no raw bytes.
  const f = await tab();
  f.idb.set('m:' + USER, { v: 4, optIn: true, pending: true });
  reload(f);
  const opened = await open(f, true);
  assert.ok(opened?.remember, 'the boot will remember again');
  assert.equal(bytesIn(opened).some(b => sameBytes(b, f.master)), false, 'no copy of the raw master key is handed out');
  assert.equal(opened.remember.held.k.extractable, false);
  f.context.__opened = opened;
  ready(f);
  await f.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
  assert.equal(f.idb.get('m:' + USER).pending, undefined, 'remembered again');
  reload(f);
  assert.ok(await open(f, false), 'and it opens');
  // "Remember encryption on this browser": the register round trip sees no raw bytes either.
  const g = await tab();
  ready(g);
  g.run(`const real = _e2eRememberWithRaw; globalThis.__arg = null;
    _e2eRememberWithRaw = async (user, held, ...rest) => { globalThis.__arg = held; return real(user, held, ...rest); };`);
  assert.equal(await g.run('e2eSetRememberDevice(true)'), true);
  const arg = g.run('__arg');
  assert.equal(bytesIn(arg).some(b => sameBytes(b, g.master)), false, 'held encrypted while the server is asked');
  assert.equal(arg.k, null, 'and dropped once sealed');
});

// ── L-3 (client) ─────────────────────────────────────────────────────────────────────
test('L-3: "unknown" (registry missing or from an older build) keeps the copy; only "revoked" deletes it', async () => {
  const f = await tab();
  const rec = await remember(f);
  reload(f);
  f.server.unknown = true;
  assert.equal(await open(f, false), null, 'cannot open now');
  assert.equal(f.idb.get('m:' + USER), rec, 'the copy is kept');
  assert.ok(f.notices.some(n => /does not know this browser's saved encryption key right now, so it was kept/.test(n)));
  assert.ok(!f.notices.some(n => /no longer remembers/.test(n)));
  reload(f);
  const viaCode = await open(f, true);
  assert.ok(viaCode, 'the recovery code works this time');
  assert.equal(f.idb.get('m:' + USER), rec, 'still kept');
  f.server.unknown = false;
  reload(f);
  assert.ok(await open(f, false), 'opens again once the registry is back');
  f.server.revoke(rec.dev);
  reload(f);
  assert.equal(await open(f, false), null);
  assert.equal(f.idb.has('m:' + USER), false, 'an explicitly revoked id deletes it');
});

// ── L-4 ──────────────────────────────────────────────────────────────────────────────
test('L-4: a browser that ran "forget all others" can still upgrade its own old-format key', async () => {
  const f = await tab();
  // A key saved before the list existed, already retired to a marker (no id).
  f.idb.set('m:' + USER, { v: 4, optIn: true, pending: true });
  f.server.register('oooooooooooooooooooooo', false);
  assert.equal(await f.run('e2eForgetRememberedDevices(null)'), 1);
  const marker = f.idb.get('m:' + USER);
  assert.equal(typeof marker.dev, 'string', 'this browser\'s marker got an id');
  const revoke = f.server.asked.find(m => m.type === 'e2e_device_revoke');
  assert.equal(revoke.keep, marker.dev, '...and was spared by it');
  assert.equal(f.server.listed.has('oooooooooooooooooooooo'), false);
  // Its own "all others" event does not remove it.
  await f.run(`_e2eOnDeviceRevoked({ keep: ${JSON.stringify(marker.dev)}, count: 1 })`);
  assert.ok(f.idb.has('m:' + USER));
  reload(f);
  const opened = await open(f, true);
  f.context.__opened = opened;
  ready(f);
  await f.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
  const rec = f.idb.get('m:' + USER);
  assert.equal(rec.pending, undefined, 'remembered again in the new format');
  assert.equal(rec.dev, marker.dev);
  assert.equal(f.server.asked.find(m => m.type === 'e2e_device_register').legacy, false);
  assert.ok(f.notices.some(n => /remembers encrypted chats again/.test(n)));
});

test('L-4: an old-format key refused after another browser forgot all others is told so, not "removed"', async () => {
  const f = await tab();
  f.server.revokedAll = true;
  f.idb.set('m:' + USER, { v: 4, optIn: true, pending: true });
  reload(f);
  f.context.__opened = await open(f, true);
  ready(f);
  await f.run(`_e2eFinishRememberUpgrade('${USER}', __opened.remember.held, __opened.remember.prior, E2E._lockGen)`);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.ok(f.notices.some(n => /Encryption was forgotten on your other browsers since this browser saved its key/.test(n)));
  assert.ok(!f.notices.some(n => /removed from the account's remembered browsers/.test(n)));
});

// ── L-5 ──────────────────────────────────────────────────────────────────────────────
test('L-5: a new id the server listed, but with no copy saved here, leaves the list again', async () => {
  const f = await tab();
  ready(f);
  // The seal works, the browser's storage then fails.
  f.run(`const realSeal = _e2eSealRemembered; _e2eSealRemembered = async (...a) => { const r = await realSeal(...a); globalThis.__idbFail = true; return r; };`);
  assert.equal(await f.run('e2eSetRememberDevice(true)'), false);
  f.run('globalThis.__idbFail = false;');
  const reg = f.server.asked.find(m => m.type === 'e2e_device_register');
  assert.ok(reg, 'it registered');
  assert.equal(f.server.listed.has(reg.id), false, 'no secret is left for an id with no copy');
  assert.ok(f.server.revoked.has(reg.id));
});

test('L-5: a forget sent while the socket is down is sent again after the reconnect', async () => {
  const f = await tab();
  const rec = await remember(f);
  ready(f);
  f.run('globalThis.__socketDown = true;');
  assert.equal(await f.run('e2eSetRememberDevice(false)'), true);
  assert.equal(f.idb.has('m:' + USER), false, 'the copy is gone');
  assert.equal(f.server.listed.has(rec.dev), true, 'the server did not get it yet');
  assert.match(f.store.get('cryptirc_e2e_revoke_queue_alice') || '', new RegExp(rec.dev));
  // A reload in between keeps the queue (localStorage); the reconnect sends it.
  const g = await sameBrowser(f);
  g.run('globalThis.__socketDown = false;');
  await g.run('_e2eFlushRevokes()');
  assert.equal(f.server.listed.has(rec.dev), false, 'the server deleted the secret');
  assert.equal(f.store.has('cryptirc_e2e_revoke_queue_alice'), false, 'and the queue is empty');
  assert.match(engine, /function e2eOnSocketAuthed\(historySync = false\) \{\n  setTimeout\(\(\) => \{ void _e2eFlushRevokes\(\); \}, 0\);/);
});

// ── L-2 / L-6 ────────────────────────────────────────────────────────────────────────
test('L-2 / L-6: the older check is gated in main.rs, and the remaining limits are documented', () => {
  const main = repoFile('src/main.rs');
  assert.match(main, /ClientMessage::E2EDeviceCheck \{ id, legacy, label \} => \{[\s\S]{0,600}let may_register = \|\| unlocked && state\.auth\.check_remember_secret_rate_limit\(username\)\.is_ok\(\);/);
  const runbook = repoFile('docs/AUDIT-RUNBOOK.md');
  assert.match(runbook, /vault is open anywhere on the account/);
  assert.match(runbook, /backup of the data directory made before a revocation/);
  assert.match(runbook, /old format is not covered by revocation until it loads this version/);
  assert.match(runbook, /rolling the server back/i);
});
