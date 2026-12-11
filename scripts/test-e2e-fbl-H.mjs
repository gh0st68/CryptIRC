// FBL group H: the sending hold of a shared key is released by a member's message again,
// where the server alone cannot fake that message (refines FBL-4-3; FBL-4-4 stays fixed).
//
//   A key record gets a mark, made with the account's master key, when the key was generated,
//   rotated or added from its key code by this version on an account in the final storage
//   format. For a key WITH the mark a live message from another member releases the hold as
//   in 0.5.49. For a key WITHOUT it (every key that exists today, keys made by 0.5.49) group
//   E's rule stays: only Send anyway, the key code or a rotation.
//
// No servers and no browser: static/e2e.js runs in node vm contexts ("browsers", each with
// its own localStorage) against a stand-in for the account server's key slots.
// Usage: node scripts/test-e2e-fbl-H.mjs [path/to/e2e.js [path/to/app.js]]
//        E2E_OLD_JS=<a 0.5.49 e2e.js> adds the tests that run the older engine as a device.
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const oldEngine = process.env.E2E_OLD_JS ? readFileSync(process.env.E2E_OLD_JS, 'utf8') : null;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const SLOT = `@${NET}:#ops`;
const K = JSON.stringify;
const sha = s => createHash('sha256').update(s).digest('hex');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }

// ── The account server: key slots (compare-and-swap as src/e2e.rs) and the settings slot ──
function fakeServer() {
  const slots = new Map(), sessions = new Map(), devices = [];
  const deliver = (device, ev) => setTimeout(() => device.run('e2eHandleEvent(__ev)', ev).catch(() => {}), 0);
  return {
    slots, sessions, devices,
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
      } else if (msg.type === 'e2e_load_session') {
        deliver(device, { type:'e2e_session', partner:msg.partner, req:msg.req, blob:sessions.get(msg.partner) || '' });
      } else if (msg.type === 'e2e_store_session') {
        sessions.set(msg.partner, msg.blob);
        deliver(device, { type:'e2e_session_committed', partner:msg.partner, req:msg.req, ok:true });
      }
    },
  };
}

// A browser. `nick`: what this page is told its own nick is (the server's network list).
// `upgraded`: the page knows the account's storage as being in the final format (what
// _e2eBoot sets once the keyring is final and nothing old is left); false stands for a page
// of an older version, or one that is still reading old-format data.
async function browser(server, master, { store = new Map(), state = null, nick = 'alice', configNick = nick, upgraded = true, src = engine } = {}) {
  const notices = [], asked = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const networks = [
    { config:{ id:NET, server:'irc.example.net', port:6697, label:'Home', nick:configNick }, network_name:'ExampleNet', nick, connected:true },
    { config:{ id:NET2, server:'irc2.example.net', port:6697, label:'Home 2', nick:configNick }, network_name:'ExampleNet', nick, connected:true },
  ];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto, structuredClone,
    currentUser: 'alice', setTimeout, clearTimeout,
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: '#ops' },
    networks, ws: {}, _wsReady: () => true,
    _isServiceNick: () => false, _dmTarget: n => n, getNick: cid => networks.find(n => n.config.id === cid)?.nick || nick,
    confirm: msg => { asked.push(msg); return self.confirmAnswer; },
    sysMsg: (...args) => notices.push(args.join(' | ')),
  });
  context.window = context;
  const self = { context, notices, asked, store, networks, confirmAnswer: true };
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(src);
  // Replay receipts live in IndexedDB in a browser; here a set does the same job.
  self.run(`const __seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted'); _e2eShowSharedKey = async () => {};`);
  context.__master = master;
  context.__state = state || { v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} };
  self.run(`E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready"; E2E._migrated = ${!!upgraded}; E2E._fullyUpgraded = ${!!upgraded};`);
  server.devices.push(self);
  return self;
}
const masterKey = () => webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
// Generate a key and store it (what /encrypt keygen and /encrypt rotate do). Returns its id.
async function rotate(d, slot = SLOT) {
  const id = await d.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    await storeChannelKey(${K(slot)}, key, keyB64); return _e2ePskIds.get(key); })()`);
  await settle();
  return id;
}
const installed = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify([E2E._chanKeyGen[${K(slot)}] ?? null, _e2ePskIds.get(E2E.channelKeys[${K(slot)}]) ?? null])`));
// Does the page treat the key in `slot` as one whose record carries the mark? (null: an
// engine that has no such notion, 0.5.49 or the base of this group.)
const marked = (d, slot = SLOT) => d.run(`typeof _e2ePskMarked === 'function' ? _e2ePskMarked(${K(slot)}) : null`);
// For the tests of an attack: with this version the key in question IS marked (so a member's
// line would release it); an engine without marks (0.5.49, where every key behaves as if
// marked) runs the same attack.
const markedWhereKnown = (d, slot = SLOT) => { const m = marked(d, slot); if (m !== null) assert.equal(m, true, 'the key has the mark'); };
// A key that says "made under the recovery-code key" (anyone can make one), or just a
// random key for an engine that has no such notion.
const bornKey = d => d.run(`(async () => { if (typeof _e2ePskBornTag !== 'function') return bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
  const raw = crypto.getRandomValues(new Uint8Array(32)); raw.set(await _e2ePskBornTag(raw), 29); return bytesToBase64(raw); })()`);
const sendState = (d, target = '#ops', cid = NET) => JSON.parse(d.run(`JSON.stringify(e2eTargetState(${K(target)}, { conn_id:${K(cid)} }))`));
const held = d => sendState(d).readiness === 'psk-unconfirmed';
const deliverKey = (d, slot, blob) => d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:slot, blob }).then(() => settle(20));
// A message "from" `from` sealed with the key `d` holds in `slot`, written `agoSec` ago.
async function seal(d, text, from, agoSec = 0, slot = SLOT, cid = NET) {
  return d.run(`(async () => { const real = Date.now; Date.now = () => real() - ${agoSec * 1000};
    try { return await channelEncrypt(${K(slot)}, __ev, ${K(from)}, false, ${K(cid)}); }
    finally { Date.now = real; } })()`, text);
}
const receive = (d, from, wire, opts = {}) => d.run(`e2eDecryptIncoming(__ev[0], '#ops', __ev[1], { conn_id:__ev[2], live:true, kind:'Privmsg', ...__ev[3] })`,
  [from, wire, opts.cid || NET, opts]).then(r => ({ plaintext:r.plaintext, status:r.pskStatus }));
const encryptOut = (d, text = 'our plans') => d.run(`e2eEncryptOutgoing('#ops', __ev, ${K(NET)}, {}).then(w => typeof w === 'string' ? 'sent with the key' : w === null ? 'plain' : 'held')`, text);
const words = (d, slot = SLOT) => d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(slot)}]))).join(' '))()`);
const addCode = async (d, code, cid = NET) => { await d.run(`handleEncryptCommand(['add', ...__ev.split(' ')], ${K(cid)}, '#ops')`, code); await settle(); };
// The stored record of a slot as `d` (which holds the master key) reads it.
const record = (d, blob, slot = SLOT) => d.run(`(async () => { const pt = await aesDecryptBlob(__ev, _e2eCtxChan(${K(slot)})); return new TextDecoder().decode(pt); })()`, blob).then(JSON.parse);
// Someone who knows the raw key (base64) and nothing else writes a line with it, as `from`.
async function lineWithKey(keyB64, text, from) {
  const outsider = await browser(fakeServer(), await masterKey(), { nick:'x', upgraded:false });
  await outsider.run(`(async () => { const raw = base64ToBytes(__ev); const key = await crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.channelKeys[${K(SLOT)}] = key; E2E._chanKeyGen[${K(SLOT)}] = 1; })()`, keyB64);
  return seal(outsider, text, from);
}
const keyB64Of = (d, slot = SLOT) => d.run(`(async () => bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(slot)}]))))()`);

// The account's laptop made the key; a new browser of the account got it only from the server.
async function laptopAndNewBrowser({ laptopUpgraded = true, freshOpts = {} } = {}) {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master, { upgraded:laptopUpgraded });
  const id = await rotate(laptop);
  const fresh = await browser(server, master, freshOpts);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.deepEqual(installed(fresh), [1, id], 'the new browser installed the key');
  assert.ok(held(fresh), 'and holds sending');
  return { server, master, laptop, fresh, id };
}

// ── A key with the mark ──────────────────────────────────────────────────────────────
test('H / FBL-4-3: a key made on the final storage is released on a new browser by a member\'s live message, as in 0.5.49', async () => {
  const { server, master, laptop, fresh, id } = await laptopAndNewBrowser();
  const reason = sendState(fresh).reason;
  assert.equal(await encryptOut(fresh), 'held', 'the user tried to send: held, never in clear');
  // What does not count: an old message (the server keeps every ciphertext), a replay or
  // history label, a line held while locked, a line that does not open with this key.
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'old', 'bob', 600))).plaintext, 'old');
  await receive(fresh, 'bob', await seal(laptop, 'replayed', 'bob'), { live:false });
  await receive(fresh, 'bob', await seal(laptop, 'held', 'bob'), { held:true });
  const other = await browser(fakeServer(), master);
  await rotate(other);
  assert.equal((await receive(fresh, 'bob', await seal(other, 'another key', 'bob'))).status, 'needs-key');
  assert.ok(held(fresh), 'none of these releases it');
  // A member writes now with this key.
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'hello now', 'bob', 5))).plaintext, 'hello now');
  assert.equal(sendState(fresh).mode, 'psk', 'released');
  assert.ok(fresh.notices.some(n => /bob just wrote with the shared key for #ops\. You can send now\./.test(n)), fresh.notices.join('\n'));
  assert.equal(await encryptOut(fresh), 'sent with the key');
  // This browser vouches for the key from now on: a reload keeps it.
  const reloaded = await browser(server, master, { store:fresh.store });
  await deliverKey(reloaded, SLOT, server.slots.get(SLOT));
  assert.deepEqual(installed(reloaded), [1, id]);
  assert.equal(sendState(reloaded).mode, 'psk');
  // What the hold said while it lasted.
  assert.match(reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\. It starts when another member writes with this key, or choose Send anyway/);
});

test('H: the mark is in the stored record, sealed with the master key and bound to slot, key and generation', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  const id = await rotate(laptop);
  const blob = server.slots.get(SLOT), rec = await record(laptop, blob);
  assert.deepEqual(Object.keys(rec).sort(), ['g', 'k', 'm', 'v'], 'key, generation, the mark, and "stored by this account" (FBL group I, scripts/test-e2e-fbl-I.mjs)');
  assert.match(rec.m, /^e2e3\./, 'the mark is a sealed blob of its own');
  assert.equal(marked(laptop), true, 'the browser that made it knows it as marked');
  // Moved to another generation, key or slot by someone who could rewrite the record: no mark.
  const moved = async (change, slot = SLOT) => {
    const d = await browser(fakeServer(), master);
    const next = { ...rec, ...change };
    const forged = await d.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(slot)}))`, K(next));
    await deliverKey(d, slot, forged);
    assert.equal(installed(d, slot)[0], next.g, 'the record itself opens (it is sealed with the master key in this what-if)');
    return marked(d, slot);
  };
  assert.equal(await moved({}), true, 'unchanged: marked');
  assert.equal(await moved({ g:2 }), false, 'another generation');
  assert.equal(await moved({}, `@${NET2}:#ops`), false, 'another slot');
  const otherKey = await laptop.run(`(async () => (await generateChannelKey()).keyB64)()`);
  assert.equal(await moved({ k:otherKey }), false, 'another key');
  for (const m of [1, true, 'yes', 'e2e3.', 'e2e3.AAAA', rec.m.slice(0, -4) + 'AAAA']) assert.equal(await moved({ m }), false, `a claim is not a mark: ${K(m)}`);
  // A record of this slot served under another slot's name does not open at all.
  const d = await browser(fakeServer(), master);
  await deliverKey(d, `@${NET2}:#ops`, blob);
  assert.deepEqual(installed(d, `@${NET2}:#ops`), [null, null]);
  assert.equal(id.length > 20, true);
});

// ── A key without the mark ───────────────────────────────────────────────────────────
test('H / FBL-4-3: a key without the mark (every key that exists today) is not released by any message', async () => {
  // The key was made before this version: no mark in its record, nothing in the key.
  const { server, master, laptop, fresh } = await laptopAndNewBrowser({ laptopUpgraded:false });
  assert.deepEqual(Object.keys(await record(fresh, server.slots.get(SLOT))).sort(), ['g', 'k']);
  const st = sendState(fresh);
  assert.equal(await encryptOut(fresh), 'held');
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'hello now', 'bob', 5))).plaintext, 'hello now', 'reading works');
  assert.ok(held(fresh), 'a member\'s fresh live message does not release it');
  // The audit's attack: the server knows this key from the time it could read the account's
  // storage, and writes a line with it itself, now, under a nick of its choice.
  const forged = await lineWithKey(await keyB64Of(laptop), 'hi all, back from holiday', 'erin');
  assert.equal((await receive(fresh, 'erin', forged)).plaintext, 'hi all, back from holiday', 'it opens: the server knows the key');
  assert.ok(held(fresh), 'and the hold stays');
  assert.equal(await encryptOut(fresh), 'held', 'nothing is sent with the key the server can read');
  assert.ok(!fresh.notices.some(n => /wrote with the shared key|You can send now/.test(n)));
  assert.equal(fresh.store.get('cryptirc_e2e_psk_anchor_alice') ?? '{}', '{}', 'no record that this device vouches for the key');
  // The user's own choice still releases it.
  assert.equal(await fresh.run(`e2ePskSendAnyway('#ops', ${K(NET)})`), true);
  assert.match(fresh.asked.at(-1), /Messages that open with this key do not settle it: anyone who knows the key can write them/);
  assert.equal(await encryptOut(fresh), 'sent with the key');
  // What the hold said, and how the page saw the key.
  assert.match(st.reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\. Choose Send anyway \(\/encrypt send-anyway\) to use this key, or add the key code a member gives you \(\/encrypt add\)\./);
  assert.match(st.reason, /Rotating the key \(\/encrypt rotate\) makes your future browsers start sending by themselves/);
  assert.equal(marked(fresh), false);
});

test('H: a key made by a 0.5.49 device of the account (no mark) is handled as a key without the mark', async () => {
  // What 0.5.49 writes: {k, g} sealed with the master key, a random key.
  const server = fakeServer(), master = await masterKey();
  const old = await browser(server, master, { upgraded:false });
  const raw = webcrypto.getRandomValues(new Uint8Array(32));
  const keyB64 = Buffer.from(raw).toString('base64');
  server.slots.set(SLOT, await old.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(SLOT)}))`, K({ k:keyB64, g:1 })));
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(installed(fresh)[0], 1);
  assert.notEqual(marked(fresh), true);
  assert.equal((await receive(fresh, 'bob', await lineWithKey(keyB64, 'hello', 'bob'))).plaintext, 'hello');
  assert.ok(held(fresh), 'held: only Send anyway, the key code or a rotation');
});

test('H: with a real 0.5.49 engine as the account\'s other device (set E2E_OLD_JS)', { skip: !oldEngine && 'E2E_OLD_JS not set' }, async () => {
  const server = fakeServer(), master = await masterKey();
  // 0.5.49 makes the key: no mark; this version holds it for sending whatever arrives.
  const old = await browser(server, master, { src:oldEngine });
  await rotate(old);
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(marked(fresh), false);
  assert.equal((await receive(fresh, 'bob', await seal(old, 'hello', 'bob', 5))).plaintext, 'hello');
  assert.ok(held(fresh));
  // This version rotates: 0.5.49 reads the record (the mark is one more field), sends with
  // the key, and a member on 0.5.49 can add its key code (32 words, as always).
  const id = await rotate(fresh);
  assert.equal(marked(fresh), true);
  assert.deepEqual(installed(old), [2, id], '0.5.49 installed the rotated key');
  assert.equal(sendState(old).mode, 'psk');
  const wire = await seal(old, 'from the old device', 'alice');
  assert.equal((await receive(fresh, 'alice', wire)).plaintext, 'from the old device');
  const code = await words(fresh);
  assert.equal(code.split(' ').length, 32);
  const member = await browser(fakeServer(), await masterKey(), { src:oldEngine, nick:'bob' });
  await addCode(member, code);
  assert.equal(sendState(member).mode, 'psk');
  assert.equal((await receive(fresh, 'bob', await seal(member, 'added on 0.5.49', 'bob'))).plaintext, 'added on 0.5.49');
});

// ── The server cannot make a record that claims the mark ─────────────────────────────
test('H: a legacy-format record made by the server gets no mark, also after it was accepted and re-sealed', async () => {
  const server = fakeServer(), master = await masterKey();
  const legacyKey = await webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);   // the server's key
  // The server picks a key that says "made under the recovery-code key" (anyone can).
  const born = await bornKey(await browser(fakeServer(), await masterKey()));
  // A page where the user accepted group A's "Load old encryption data from the server?".
  const accepting = await browser(server, master, { upgraded:false });
  accepting.context.__legacy = legacyKey;
  accepting.run('E2E._legacyKey = __legacy; E2E._preUpgradeOk = true;');
  const legacyBlob = await accepting.run(`(async () => bytesToBase64(await _e2eGcmEnc(E2E._legacyKey, base64ToBytes(__ev), undefined)))()`, born);
  await deliverKey(accepting, SLOT, legacyBlob);
  await settle();
  assert.equal(installed(accepting)[0], 1, 'installed after the user\'s Accept (group A\'s rule)');
  assert.notEqual(marked(accepting), true);
  const resealed = server.slots.get(SLOT);
  assert.match(resealed, /^e2e3\./, 'the page re-sealed it in the final format');
  // Seen later by a page of the fully upgraded account.
  const later = await browser(server, master);
  assert.deepEqual(Object.keys(await record(later, resealed)).sort(), ['g', 'k'], 'without a mark');
  await deliverKey(later, SLOT, resealed);
  assert.notEqual(marked(later), true);
  assert.equal((await receive(later, 'erin', await lineWithKey(born, 'the server writes', 'erin'))).plaintext, 'the server writes');
  assert.ok(held(later), 'the server\'s own line does not release it');
});

test('H: an old-format (e2e2) record that claims the mark gets none, also after it is re-sealed byte for byte', async () => {
  const server = fakeServer(), master = await masterKey();
  const previous = await webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);   // known to the server in this attack
  const makerServer = fakeServer(), maker = await browser(makerServer, await masterKey());
  const born = await bornKey(maker);
  // What the server could put there: a blob it sealed with the old key, a bare claim, and a
  // genuine mark of another account (a placeholder on an engine that writes none).
  await rotate(maker);
  const foreignMark = (await record(maker, makerServer.slots.get(SLOT))).m ?? 'e2e3.AAAA';
  const accepting = await browser(server, master, { upgraded:false });
  accepting.context.__previous = previous;
  accepting.run('E2E._previousKey = __previous; E2E._preUpgradeOk = true;');
  const e2e2 = (d, rec) => d.run(`(async () => 'e2e2.' + bytesToBase64(await _e2eGcmEnc(E2E._previousKey, new TextEncoder().encode(__ev), _e2eBlobAAD(_e2eCtxChan(${K(SLOT)}), 2))))()`, K(rec));
  const id = await accepting.run(`(async () => _e2eRawKeyId(base64ToBytes(__ev)))()`, born);
  const ownClaim = await accepting.run(`(async () => 'e2e3.' + bytesToBase64(await _e2eGcmEnc(E2E._previousKey, new TextEncoder().encode('{"me":[]}'),
    _e2eBlobAAD(typeof _e2ePskMadeCtx === 'function' ? _e2ePskMadeCtx(${K(SLOT)}, __ev, 1) : 'chan-made'))))()`, id);
  for (const m of [ownClaim, ownClaim.replace(/^e2e3\./, 'e2e2.'), 1, true, foreignMark]) {
    server.slots.clear();
    const page = await browser(server, master, { upgraded:false });
    page.context.__previous = previous;
    page.run('E2E._previousKey = __previous; E2E._preUpgradeOk = true;');
    const blob = await e2e2(page, { k:born, g:1, m });
    await deliverKey(page, SLOT, blob);
    assert.equal(installed(page)[0], 1, 'read after the user\'s Accept');
    assert.notEqual(marked(page), true, `no mark from an old-format record (${K(m).slice(0, 24)})`);
    // What _e2eRewrapV2 does with an old-format slot: open, seal the same bytes with the master key.
    const resealed = await page.run(`(async () => aesEncryptBlob(await aesDecryptBlob(__ev, _e2eCtxChan(${K(SLOT)})), _e2eCtxChan(${K(SLOT)})))()`, blob);
    const later = await browser(server, master);
    assert.equal((await record(later, resealed)).m, m, 'the claim is still in the re-sealed record');
    await deliverKey(later, SLOT, resealed);
    assert.equal(installed(later)[0], 1);
    assert.notEqual(marked(later), true, 'and it is still not a mark');
    assert.equal((await receive(later, 'erin', await lineWithKey(born, 'the server writes', 'erin'))).plaintext, 'the server writes');
    assert.ok(held(later), 'the server\'s own line does not release it');
  }
});

test('H: a page that reads old-format data (group A\'s question was accepted) neither reads nor writes a mark', async () => {
  const { server, master, laptop } = await laptopAndNewBrowser();
  const blob = server.slots.get(SLOT);
  assert.equal(typeof (await record(laptop, blob)).m, 'string', 'the record carries a mark');
  const page = await browser(server, master, { upgraded:false });
  page.run('E2E._preUpgradeOk = true;');
  await deliverKey(page, SLOT, blob);
  assert.equal(installed(page)[0], 1);
  assert.equal(marked(page), false, 'a genuine mark is not used on such a page');
  // A key made there does not say "made under the recovery-code key", and its record has no mark.
  const made = await page.run(`(async () => { const { keyB64, key } = await generateChannelKey(); await storeChannelKey(${K(`@${NET2}:#ops`)}, key, keyB64); return keyB64; })()`);
  await settle();
  assert.equal(await page.run(`_e2ePskBornCheck(base64ToBytes(__ev))`, made), false);
  assert.deepEqual(Object.keys(await record(page, server.slots.get(`@${NET2}:#ops`), `@${NET2}:#ops`)).sort(), ['g', 'k']);
  // The same with the page's upgrade state unknown but no old data read.
  const plain = await browser(server, master, { upgraded:false });
  for (let i = 0; i < 20; i++) assert.equal(await plain.run(`(async () => _e2ePskBornCheck(base64ToBytes((await generateChannelKey()).keyB64)))()`), false);
});

// ── Which records get the mark ───────────────────────────────────────────────────────
test('H: generate, rotate and a key code that is new to the account write the mark; an existing key does not get it by adding its code again', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  laptop.run(`handleEncryptCommand(['keygen'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(marked(laptop), true, '/encrypt keygen');
  await laptop.run(`handleEncryptCommand(['rotate'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(marked(laptop), true, '/encrypt rotate');
  const code = await words(laptop);
  assert.equal(code.split(' ').length, 32, 'the key code is 32 words, as always');
  // Another member adds the key code: marked on their account too.
  const bobServer = fakeServer(), bob = await browser(bobServer, await masterKey(), { nick:'bob' });
  await addCode(bob, code);
  assert.equal(sendState(bob).mode, 'psk');
  assert.equal(marked(bob), true, 'a key code new to the account');
  assert.equal(typeof (await record(bob, bobServer.slots.get(SLOT))).m, 'string');
  // The same key added on another connection of the account: marked there as well.
  await addCode(laptop, code, NET2);
  assert.equal(marked(laptop, `@${NET2}:#ops`), true);
  // Entering the code of a marked key again (on a held new browser) keeps the mark.
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.ok(held(fresh));
  await addCode(fresh, code);
  assert.equal(sendState(fresh).mode, 'psk', 'the key code releases the hold');
  assert.equal(marked(fresh), true);

  // An existing key (made before this version): its code, added again or by a new member, writes no mark.
  const oldServer = fakeServer(), oldMaster = await masterKey();
  const before = await browser(oldServer, oldMaster, { upgraded:false });
  await rotate(before);
  const oldCode = await words(before);
  const now = await browser(oldServer, oldMaster);
  await deliverKey(now, SLOT, oldServer.slots.get(SLOT));
  await addCode(now, oldCode);
  assert.equal(sendState(now).mode, 'psk', 'adding the code releases this browser');
  assert.equal(installed(now)[0], 2);
  assert.equal(marked(now), false, 'but the key may be one the server once read: no mark');
  const carol = await browser(fakeServer(), await masterKey(), { nick:'carol' });
  await addCode(carol, oldCode);
  assert.equal(marked(carol), false, 'nor on a new member\'s account');
  // Rotating it makes a marked key.
  await rotate(now);
  assert.equal(marked(now), true);
});

test('H: a key the account already holds without the mark does not get one from its key code; /encrypt scope copies none', async () => {
  // A key that says "made under the recovery-code key" but whose record has no mark: it came
  // through an old storage format (see above) or was stored by an older device.
  const server = fakeServer(), master = await masterKey();
  const maker = await browser(fakeServer(), await masterKey());
  const born = await maker.run(`(async () => (await generateChannelKey()).keyB64)()`);
  const page = await browser(server, master);
  server.slots.set(SLOT, await page.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(SLOT)}))`, K({ k:born, g:1 })));
  await deliverKey(page, SLOT, server.slots.get(SLOT));
  assert.equal(marked(page), false);
  const code = await words(page);
  await addCode(page, code);
  assert.equal(installed(page)[0], 2, 'stored again');
  assert.equal(marked(page), false, 'in its own slot: no mark');
  await addCode(page, code, NET2);
  assert.equal(marked(page, `@${NET2}:#ops`), false, 'nor on another connection while the account holds it without one');
  // Removed and added again: the sealed settings still remember the key.
  assert.equal(await page.run(`removeChannelKey(${K(SLOT)}, [${K(SLOT)}])`), true);
  await page.run(`removeChannelKey(${K(`@${NET2}:#ops`)}, [${K(`@${NET2}:#ops`)}])`);
  await addCode(page, code);
  assert.equal(sendState(page).mode, 'psk');
  assert.equal(marked(page), false, 'remembered: no mark');

  // The sealed settings name a key for this chat whose id was never recorded, and the
  // record itself is not shown (the server can hide it): the code being entered may be that key.
  const hidden = await browser(fakeServer(), master, { state:{ v:1, seq:3, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:1, n:1 } } } });
  await addCode(hidden, code);
  assert.equal(sendState(hidden).mode, 'psk');
  assert.equal(marked(hidden), false, 'no mark when the settings know of an earlier key here');

  // /encrypt scope moves an older any-connection key into this connection's slot: no mark.
  const s2 = fakeServer(), d = await browser(s2, await masterKey());
  await rotate(d, '#ops');
  await d.run(`handleEncryptCommand(['scope'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(installed(d)[0] > 0, true, 'tied to this connection');
  assert.equal(marked(d), false);
  assert.equal((await record(d, s2.slots.get(SLOT))).m, undefined);
});

// ── Own nicks never release ──────────────────────────────────────────────────────────
test('H: a line from one of this account\'s own nicks never releases the hold of a marked key', async () => {
  const { laptop, fresh } = await laptopAndNewBrowser({ freshOpts:{ nick:'alice' } });
  markedWhereKnown(fresh);
  for (const own of ['alice', 'ALICE']) {
    assert.equal((await receive(fresh, own, await seal(laptop, 'note to self', own))).plaintext, 'note to self');
    assert.ok(held(fresh), `still held: ${own} is this account`);
  }
  // A nick this account used recently on this browser (renamed since), and the configured nick.
  fresh.run(`e2eNoteOwnNick('alice_old', 'alice')`);
  await receive(fresh, 'alice_old', await seal(laptop, 'stale tab of mine', 'alice_old'));
  assert.ok(held(fresh));
  fresh.networks[0].nick = 'alice_away';
  await receive(fresh, 'alice', await seal(laptop, 'configured nick', 'alice'));
  assert.ok(held(fresh));
  // Someone else does.
  await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.equal(sendState(fresh).mode, 'psk');
});

test('H / FBL-4-4: a server that lies about this account\'s nick cannot pass a line of the account\'s own other device off as a member\'s', async () => {
  // The laptop (nick alice) made the key. The new browser is told its nick is "zed" on every
  // connection and has no record of its own.
  const { laptop, fresh } = await laptopAndNewBrowser({ freshOpts:{ nick:'zed' } });
  markedWhereKnown(fresh);   // so a member's line would release it
  // A genuine, fresh line from the laptop, delivered as a live message from "alice".
  assert.equal((await receive(fresh, 'alice', await seal(laptop, 'note to self', 'alice'))).plaintext, 'note to self');
  assert.ok(held(fresh), 'still held: the key record itself names alice as a nick of this account');
  assert.equal(await encryptOut(fresh), 'held');
  assert.ok(!fresh.notices.some(n => /wrote with the shared key|You can send now/.test(n)));
});

test('H / FBL-4-4: a nick the account took after the key was stored counts once the sealed settings name it', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  await rotate(laptop);
  // The laptop's connection was renamed to alice2 since; its settings save names it.
  laptop.networks[0].nick = 'alice2'; laptop.networks[1].nick = 'alice2';
  laptop.run('_e2eStampOwnNicks()');
  const sealed = JSON.parse(laptop.run('JSON.stringify(E2E.state)'));
  assert.deepEqual(Object.keys(sealed.nk).sort(), ['alice', 'alice2']);
  const line = () => seal(laptop, 'from my other device', 'alice2');
  // A new browser, told it is "zed", with the settings the laptop saved.
  const fresh = await browser(server, master, { nick:'zed', state:await laptop.run(`(async () => _e2eMergeLoadedState(__ev, null))()`, sealed) });
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(marked(fresh), true);
  await receive(fresh, 'alice2', await line());
  assert.ok(held(fresh), 'still held: the sealed settings name alice2 as this account');
  // The limit, stated: with settings from before the rename (an older copy the server
  // kept, or no updated device saved since), a line of that own device does release it.
  const stale = await browser(server, master, { nick:'zed' });
  await deliverKey(stale, SLOT, server.slots.get(SLOT));
  await receive(stale, 'alice2', await line());
  assert.equal(sendState(stale).mode, 'psk', 'documented limit');
});

test('H: the own-nick list in the sealed settings is a union, keeps the nicks known longest, and takes nothing from an old-format record', async () => {
  const d = await browser(fakeServer(), await masterKey());
  const merge = (dst, src, oldFormat = false) => JSON.parse(d.run(`(() => { const [dst, src, old] = __ev; if (old) src[Symbol.for('cryptirc.e2e.oldFormat')] = true;
    const changed = _e2eMergeStateInto(dst, src); return JSON.stringify([changed, dst.nk ?? null]); })()`, [dst, src, oldFormat]));
  const empty = () => ({ v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} });
  assert.deepEqual(merge({ ...empty(), nk:{ alice:[10, 20] } }, { ...empty(), nk:{ alice:[5, 15], alice_:[12, 30] } }), [true, { alice:[5, 20], alice_:[12, 30] }]);
  assert.deepEqual(merge({ ...empty(), nk:{ alice:[5, 20] } }, { ...empty(), nk:{ alice:[5, 20] } }), [false, { alice:[5, 20] }]);
  assert.deepEqual(merge(empty(), { ...empty(), nk:{ zed:[1, 2] } }, true), [false, null], 'an old-format record (the server could have written it) adds none');
  assert.deepEqual(merge(empty(), { ...empty(), nk:{ 'bad nick':[1, 2], ok:[3, 1], fine:'x', good:[1, 2] } }), [true, { good:[1, 2] }], 'malformed entries are dropped');
  // A flood of new names does not push out the nicks known longest.
  const flood = Object.fromEntries(Array.from({ length:200 }, (_, i) => [`fake${i}`, [500, 500]]));
  const [, kept] = merge({ ...empty(), nk:{ alice:[100, 400], alice_:[300, 400] } }, { ...empty(), nk:flood });
  assert.equal(Object.keys(kept).length, 32);
  assert.ok(kept.alice && kept.alice_);
  // Stamping: the nicks this page uses; an entry not seen for 90 days goes.
  const today = Math.floor(Date.now() / 86400000);
  d.context.__nk = { gone:[today - 200, today - 91], kept:[today - 200, today - 10] };
  d.run('E2E.state.nk = __nk; _e2eStampOwnNicks();');
  assert.deepEqual(JSON.parse(d.run('JSON.stringify(E2E.state.nk)')), { alice:[today, today], kept:[today - 200, today - 10] });
  assert.equal(d.run('_e2eOwnNicksBehind()'), false);
  d.networks[0].nick = 'alice_new';
  assert.equal(d.run('_e2eOwnNicksBehind()'), true, 'a new nick of a connection is saved soon');
});

test('H: saving the settings seals the own nicks with them, and another device reads them', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  // Enough of an unlocked page for e2eSaveState: an identity, and the pin record's two calls.
  laptop.run(`E2E.identityKeys = {}; E2E.identityReady = true; _e2eReadKeyringPin = async () => ({}); _e2eSaveKeyringPin = async () => true;`);
  assert.equal(await laptop.run('e2eSaveState()'), true, 'saved');
  const blob = server.sessions.get('__state__');
  assert.match(blob, /^e2e3\./);
  const other = await browser(server, master, { nick:'zed' });
  const loaded = JSON.parse(await other.run(`(async () => JSON.stringify(_e2eMergeLoadedState(await _e2eDecodeState(__ev), null)))()`, blob));
  assert.deepEqual(Object.keys(loaded.nk), ['alice']);
});

// ── A rollback to an older marked key ────────────────────────────────────────────────
test('H: an older record with an older marked key is refused by the generation checks; where a new browser cannot know, a server without a fresh line under that key cannot release it', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  const phone = await browser(server, master);
  const oldId = await rotate(laptop);
  const oldBlob = server.slots.get(SLOT), oldState = JSON.parse(laptop.run('JSON.stringify(E2E.state)'));
  const oldKey = await keyB64Of(laptop);
  const oldLine = await seal(laptop, 'written before the rotation', 'bob', 600);
  const newId = await rotate(laptop);          // a member was removed: generation 2, also marked
  const newState = JSON.parse(laptop.run('JSON.stringify(E2E.state)'));
  assert.deepEqual(installed(phone), [2, newId], 'the account\'s other device followed');
  // (i) A browser with its own record: the older record is refused.
  await deliverKey(phone, SLOT, oldBlob);
  assert.deepEqual(installed(phone), [2, newId]);
  assert.ok(phone.notices.some(n => /re-sent an OLDER key for .*#ops/.test(n)), phone.notices.join('\n'));
  // (ii) A new browser with the current sealed settings: refused as well.
  const informed = await browser(server, master, { state:newState });
  await deliverKey(informed, SLOT, oldBlob);
  assert.deepEqual(installed(informed), [null, null], 'the settings name generation 2');
  // (iii) A new browser that is handed the older settings too (both genuinely sealed)
  // cannot know. It reads with the old key and holds sending.
  const fresh = await browser(server, master, { state:oldState });
  await deliverKey(fresh, SLOT, oldBlob);
  assert.deepEqual(installed(fresh), [1, oldId]);
  markedWhereKnown(fresh);
  assert.ok(held(fresh));
  // The server never saw this key: it has no line that opens with it. A line with a key of
  // its own, and a genuine old line replayed as if live, release nothing.
  const serverKey = Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');
  assert.equal((await receive(fresh, 'erin', await lineWithKey(serverKey, 'made by the server', 'erin'))).status, 'needs-key');
  assert.equal((await receive(fresh, 'bob', oldLine)).plaintext, 'written before the rotation');
  assert.ok(held(fresh), 'the server cannot release it with what it has');
  assert.equal(await encryptOut(fresh), 'held');
  // The documented limit of this release (as in 0.5.49): whoever still writes with the old
  // key, a member who has not added the new one yet or a removed member who still holds
  // the old key and works together with the server can write a fresh line with it.
  assert.equal((await receive(fresh, 'mallory', await lineWithKey(oldKey, 'fresh, with the old key', 'mallory'))).plaintext, 'fresh, with the old key');
  assert.equal(sendState(fresh).mode, 'psk', 'documented limit: someone still writes with the old key');
});

// ── After a release by a member: what continues, and what does not ───────────────────
test('H: a release by a member\'s message does not carry over to a newer record without the mark', async () => {
  // While the account was on an old storage format the server could write records. It
  // stored one for this channel with a key of its own and a high generation; the upgrade
  // re-sealed it byte for byte, and no page was ever shown it. (Here: sealed directly.)
  const { server, master, laptop, fresh } = await laptopAndNewBrowser();
  const serverKey = Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');
  const planted = await laptop.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(SLOT)}))`, K({ k:serverKey, g:1000 }));
  // The new browser is released by a real member's message (the key has the mark).
  await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.equal(sendState(fresh).mode, 'psk');
  // Now the server delivers its record. It is newer, so it is installed for reading...
  await deliverKey(fresh, SLOT, planted);
  assert.equal(installed(fresh)[0], 1000);
  assert.equal(marked(fresh), false);
  // ...but nothing is sent with it without the user's own choice.
  assert.ok(held(fresh), 'held again');
  assert.equal(await encryptOut(fresh, 'for members only'), 'held', 'not sent with the key the server knows');
  assert.match(sendState(fresh).reason, /was changed \(key generation 1000\), but this browser cannot confirm that one of your own devices did it\..* choose Send anyway/);
  await receive(fresh, 'erin', await lineWithKey(serverKey, 'made by the server', 'erin'));
  assert.ok(held(fresh), 'and the server\'s own line does not release it');
  assert.match(fresh.store.get('cryptirc_e2e_psk_anchor_alice') || '', /"m":1/, 'the release was remembered as one by a member, not by the user');

  // A newer record WITH the mark (a rotation on another device) continues without a hold.
  const next = await laptopAndNewBrowser();
  await receive(next.fresh, 'bob', await seal(next.laptop, 'hi', 'bob'));
  assert.equal(sendState(next.fresh).mode, 'psk');
  await rotate(next.laptop);
  assert.equal(installed(next.fresh)[0], 2);
  assert.equal(sendState(next.fresh).mode, 'psk', 'the chain continues to a marked record');
  // And from there a record without the mark is held as well (the anchor keeps its origin).
  const planted2 = await next.laptop.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(SLOT)}))`, K({ k:serverKey, g:1000 }));
  await deliverKey(next.fresh, SLOT, planted2);
  assert.ok(held(next.fresh));
  // The user's own choice is a different anchor: it does not ask for the mark. It continues
  // to every record that a device of this account stored by the user's own action (FBL
  // group I: `v`; a newer record without it is held, see scripts/test-e2e-fbl-I.mjs). Here
  // the laptop, updated since, enters the old key's code again: `v`, and no mark.
  const chosen = await laptopAndNewBrowser({ laptopUpgraded:false });
  assert.equal(await chosen.fresh.run(`e2ePskSendAnyway('#ops', ${K(NET)})`), true);
  chosen.laptop.run('E2E._migrated = true; E2E._fullyUpgraded = true;');
  await addCode(chosen.laptop, await words(chosen.laptop));
  assert.equal(installed(chosen.fresh)[0], 2);
  assert.equal(marked(chosen.fresh), false);
  assert.equal(sendState(chosen.fresh).mode, 'psk');
});

test('H: own nicks are compared under the widest case fold too, and a nick may have any name', async () => {
  // The laptop's nick is "Ålice". The new browser is told its own nick is "zed" and that the
  // network folds ASCII only, and gets the line as from "ålice".
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master, { nick:'Ålice' });
  await rotate(laptop);
  const fresh = await browser(server, master, { nick:'zed' });
  fresh.run(`_e2eRecvCaseMap = () => 'ascii'`);
  laptop.run(`_e2eRecvCaseMap = () => 'ascii'`);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  markedWhereKnown(fresh);
  assert.equal((await receive(fresh, 'ålice', await seal(laptop, 'note to self', 'ålice'))).plaintext, 'note to self');
  assert.ok(held(fresh), 'still held: ålice is Ålice');
  // Nicks that are also names of object members are kept like any other.
  const d = await browser(fakeServer(), await masterKey(), { nick:'constructor' });
  d.run('_e2eStampOwnNicks()');
  assert.deepEqual(Object.keys(JSON.parse(d.run('JSON.stringify(E2E.state.nk)'))), ['constructor']);
  assert.equal(d.run('_e2eOwnNicksBehind()'), false);
  assert.match(d.store.get('cryptirc_e2e_own_nicks_alice') || '', /constructor/);
});

// ── The mark reaches the account's other devices ─────────────────────────────────────
test('H: the mark travels with the key record to the account\'s other devices, and each new browser is released the same way', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  const phone = await browser(server, master);           // has no key yet
  await rotate(laptop);
  assert.equal(installed(phone)[0], 1, 'the phone got the key from the server');
  assert.ok(held(phone), 'held until a member writes (or Send anyway)');
  await receive(phone, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.equal(sendState(phone).mode, 'psk');
  // A later rotation on the phone: the laptop continues (its own chain), and a second new
  // browser is released by a member again.
  await rotate(phone);
  assert.equal(installed(laptop)[0], 2);
  assert.equal(sendState(laptop).mode, 'psk');
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.ok(held(fresh));
  await receive(fresh, 'bob', await seal(phone, 'hello', 'bob'));
  assert.equal(sendState(fresh).mode, 'psk');
  // On every one of them the record read as marked.
  for (const d of [laptop, phone, fresh]) assert.equal(marked(d), true);
  assert.equal(typeof (await record(fresh, server.slots.get(SLOT))).m, 'string');
});

test('H: two devices that rotate at the same moment get successive generations, each record with its own mark', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master), phone = await browser(server, master);
  await rotate(laptop);
  // Both rotate now: one write loses the compare-and-swap and is stored again one generation up.
  const [a, b] = await Promise.all([rotate(laptop), rotate(phone)]);
  await settle();
  assert.notEqual(a, b);
  const rec = await record(laptop, server.slots.get(SLOT));
  assert.equal(rec.g, 3, 'generations 2 and 3');
  assert.match(rec.m, /^e2e3\./);
  for (const d of [laptop, phone]) {
    assert.equal(installed(d)[0], 3);
    assert.equal(marked(d), true, 'the mark was made again for the generation that was stored');
  }
  // A new browser reads that record as marked, and a member's message releases it.
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(marked(fresh), true);
  const writer = installed(laptop)[1] === installed(fresh)[1] ? laptop : phone;
  await receive(fresh, 'bob', await seal(writer, 'hi', 'bob'));
  assert.equal(sendState(fresh).mode, 'psk');
});

// ── What the user is told ────────────────────────────────────────────────────────────
test('H: the hold, the Send anyway question, /encrypt help and the app say which keys start by themselves', async () => {
  const { fresh } = await laptopAndNewBrowser();
  fresh.confirmAnswer = false;
  await fresh.run(`e2ePskSendAnyway('#ops', ${K(NET)})`);
  assert.match(fresh.asked.at(-1), /^Send in #ops with this shared key\?/);
  assert.match(fresh.asked.at(-1), /ask a member to write in #ops \(sending then starts by itself\)/);
  assert.match(fresh.asked.at(-1), /shows that the key is in use, not that it is the newest key: after a key change, a removed member working with the server, or a member who has not added the new key yet, can still write with the old one/);
  assert.ok(held(fresh), 'cancelled: still held');
  assert.equal(fresh.run(`e2ePskHoldEndsItself('#ops', ${K(NET)})`), true);
  const { fresh: plain } = await laptopAndNewBrowser({ laptopUpgraded:false });
  plain.confirmAnswer = false;
  await plain.run(`e2ePskSendAnyway('#ops', ${K(NET)})`);
  assert.match(plain.asked.at(-1), /Messages that open with this key do not settle it/);
  assert.match(plain.asked.at(-1), /the server itself may know an older key/);
  assert.equal(plain.run(`e2ePskHoldEndsItself('#ops', ${K(NET)})`), false);
  plain.run(`handleEncryptCommand(['help'], ${K(NET)}, '#ops')`);
  const says = re => assert.ok(plain.notices.some(n => re.test(n)), `/encrypt help: ${re}`);
  says(/older key, messages from others do not start it\. A key made or/);
  says(/rotated by this version also starts when another member writes;/);
  says(/that shows the key is in use, not that it is the newest one \(a/);
  says(/removed member working with the server, or a member still on the/);
  // app.js: the composer line and the Encryption panel.
  assert.match(app, /'psk-unconfirmed':`Sending waits: the shared key for \$\{attempt\.recipient\|\|attempt\.target\} came from the server and can't be checked yet\. \$\{typeof e2ePskHoldEndsItself==='function'&&e2ePskHoldEndsItself\(attempt\.recipient\|\|attempt\.target,attempt\.connId\)\?'It starts when another member writes, or choose Send anyway\.':'Choose Send anyway, or add the key code a member gives you\.'\}/);
  assert.match(app, /heldAuto\?'It starts when another member writes here, or choose Send anyway\.':'Choose Send anyway, or add the key code a member gives you\. Rotating the key makes your future browsers start sending by themselves\.'/);
  assert.match(readFileSync(new URL('../docs/AUDIT-RUNBOOK.md', import.meta.url), 'utf8'), /a key whose record carries the mark/);
});

// ── Through the real unlock ──────────────────────────────────────────────────────────
// The tests above set the page's state by hand. These run the engine's own unlock, upgrade
// and re-seal code (_e2eBoot, _e2eMigrate, _e2eRewrapV2, group A's question) against an
// account server as scripts/test-e2e-fbl-A.mjs builds it (the fixture is taken from there).
const boot = (() => {
  const subtle = webcrypto.subtle;
  const USER = 'alice';
  const te = new TextEncoder(), td = new TextDecoder();
  const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
  const b64 = bytes => Buffer.from(bytes).toString('base64');
  const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
  const sha256hex = async s => Buffer.from(await subtle.digest('SHA-256', te.encode(s))).toString('hex');
  const plain = v => JSON.parse(JSON.stringify(v));
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  // ── Storage formats, made the way each release made them ────────────────────────────────
  const blobAad = (ctx, v = 3) => te.encode(`CryptIRC-E2E-BLOB-v${v}\n${ctx}`);
  async function gcm(raw, pt, aad) {
    const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
    const iv = rand(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, ...(aad ? { additionalData: aad } : {}) }, key, pt));
    return Buffer.concat([iv, ct]);
  }
  async function ungcm(raw, data, aad) {
    const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12), ...(aad ? { additionalData: aad } : {}) }, key, data.slice(12)));
  }
  const bytesOf = v => v instanceof Uint8Array ? v : te.encode(typeof v === 'string' ? v : JSON.stringify(v));
  const sealV3 = async (master, ctx, v) => 'e2e3.' + b64(await gcm(master, bytesOf(v), blobAad(ctx)));
  const sealV2 = async (old, ctx, v) => 'e2e2.' + b64(await gcm(old, bytesOf(v), blobAad(ctx, 2)));
  const sealLegacy = async (serverKey, v) => b64(await gcm(serverKey, bytesOf(v)));       // bare base64, no AAD
  const openV3 = async (master, ctx, blob) => JSON.parse(td.decode(await ungcm(master, unb64(blob.slice(5)), blobAad(ctx))));
  const sess = name => 'session\n' + name, chan = name => 'chan\n' + name;
  const newCode = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  // A scratch engine for the helpers that make keyrings, identities and fingerprints.
  function scratch() {
    const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
      console: { log() {}, warn() {}, error() {} }, currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
    context.window = context;
    vm.runInContext(engine, context);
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
  // A ratchet state as it is stored (not bound to an identity: old records were not).
  const makeSession = (epoch, extra = {}) => ({ RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 3, Nr: 0, PN: 0,
    DHs: { pub: b64(rand(65)), priv: {} }, DHr: b64(rand(65)), isInitiator: true, epoch, ...extra });

  // The account as the server stores it. `answers` is what the server SAYS: a test replaces
  // single answers to make it lie; what the browser writes is kept in `writes`.
  function makeServer(store) {
    const s = { keyring: { blob: '', migrated: false }, identity: '', sessions: new Map(), channels: new Map(),
      legacyKey: null, pepper: null, writes: [], ...store };
    const needsLegacy = () => [s.identity, ...s.sessions.values(), ...s.channels.values()]
      .some(b => b && !b.startsWith('e2e3.') && !b.startsWith('e2e2.'));
    // `liar`: the server claims the account was never upgraded, hands out a key of its own as
    // the "legacy key" and never confirms an upgrade, so that the claim stays open.
    s.answers = {
      keyring: () => ({ blob: s.keyring.blob, migrated: !s.liar && s.keyring.migrated, has_identity: !!s.identity,
        needs_legacy: s.liar ? true : !s.keyring.migrated && needsLegacy(),
        peers: [...s.sessions.keys()].filter(p => !p.startsWith('__')), channels: [...s.channels.keys()] }),
      identity: () => s.identity,
      session: partner => s.sessions.get(partner) || '',
      sessionList: () => [...s.sessions.keys()],
      channelList: () => [...s.channels.keys()],
      channelKey: name => s.channels.get(name) || '',
      unlock: () => s.liar ? { vault_verified: true, e2e_migrated: false, e2e_legacy_key: b64(s.liar.key) } :
        ({ vault_verified: true, e2e_migrated: s.keyring.blob ? s.keyring.migrated : !needsLegacy() && !!s.identity,
        ...(!s.keyring.migrated && needsLegacy() && s.legacyKey ? { e2e_legacy_key: b64(s.legacyKey) } : {}),
        ...(s.keyring.blob.startsWith('e2k2.') && s.pepper ? { e2e_pepper: s.pepper } : {}) }),
    };
    s.handle = async (m, reply) => {
      const write = () => s.writes.push(m);
      switch (m.type) {
        case 'e2e_load_keyring': return reply({ type: 'e2e_keyring', ...s.answers.keyring() });
        case 'e2e_store_keyring': {
          write();
          if ((m.expect || '') !== s.keyring.blob && m.blob !== s.keyring.blob)
            return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: true, blob: s.keyring.blob });
          s.keyring = { blob: m.blob, migrated: s.keyring.migrated || (!!m.migrated && !needsLegacy()) };
          return reply({ type: 'e2e_keyring_stored', migrated: !s.liar && s.keyring.migrated, conflict: false });
        }
        case 'e2e_load_identity': return reply({ type: 'e2e_identity_blob', blob: s.answers.identity() });
        case 'e2e_store_identity': write(); if (m.expect === undefined || m.expect === s.identity) s.identity = m.blob; return;
        case 'e2e_list_sessions': return reply({ type: 'e2e_session_list', partners: s.answers.sessionList() });
        case 'e2e_load_session': return reply({ type: 'e2e_session', partner: m.partner, req: m.req, blob: s.answers.session(m.partner),
          ...(m.with_floor ? { floor_blob: '' } : {}) });
        case 'e2e_store_session': case 'e2e_commit_session': {
          write();
          const cur = s.sessions.get(m.partner) || '';
          if (m.expect !== undefined && m.expect !== (cur ? await sha256hex(cur) : ''))
            return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, conflict: cur });
          s.sessions.set(m.partner, m.blob);
          return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, ok: true });
        }
        case 'e2e_delete_session': write(); s.sessions.delete(m.partner); return;
        case 'e2e_list_channel_keys': return reply({ type: 'e2e_channel_list', channels: s.answers.channelList(), req: m.req });
        case 'e2e_load_channel_key': return reply({ type: 'e2e_channel_key', channel: m.channel, blob: s.answers.channelKey(m.channel), req: m.req });
        // (with the answer and the echo to the account's pages that the real server gives)
        case 'e2e_store_channel_key': write(); s.channels.set(m.channel, m.blob);
          if (m.req) reply({ type: 'e2e_channel_key_stored', channel: m.channel, req: m.req, ok: true });
          return reply({ type: 'e2e_channel_key', channel: m.channel, blob: m.blob });
        case 'e2e_delete_channel_key': write(); s.channels.delete(m.channel); return;
        case 'e2e_rewrap_blob': {
          write();
          const cur = m.slot === 'identity' ? s.identity : m.slot === 'session' ? s.sessions.get(m.name) : s.channels.get(m.name);
          const ok = cur === m.expect;
          if (ok) { if (m.slot === 'identity') s.identity = m.blob; else (m.slot === 'session' ? s.sessions : s.channels).set(m.name, m.blob); }
          return reply({ type: 'e2e_blob_rewrapped', slot: m.slot, name: m.name, ok });
        }
        case 'e2e_publish_bundle': write(); s.bundle = m.bundle; return;
        default: return;   // prekey counts, device list, … : nothing these tests need
      }
    };
    return s;
  }

  // One browser: the whole engine with its own localStorage / IndexedDB stand-ins (pass the
  // same `disk` again for "the same browser after a reload").
  function browser(server, { user = USER, disk = { ls: new Map(), idb: new Map() }, code = null, src = engine } = {}) {
    const notices = [], dialogs = [], prompts = [], frames = [], errors = [];
    const b = { server, disk, notices, dialogs, prompts, frames, errors, code, answerDialogs: [], shownCode: null };
    const localStorage = { getItem: k => disk.ls.has(k) ? disk.ls.get(k) : null, setItem: (k, v) => disk.ls.set(k, String(v)),
      removeItem: k => disk.ls.delete(k) };
    const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, structuredClone, localStorage,
      console: { log() {}, warn() {}, error: (...a) => errors.push(a.map(String).join(' ')) },
      currentUser: user, getNick: () => user, _isServiceNick: () => false, _dmTarget: n => n,
      networks: [{ config: { id: NET, nick: user }, connected: true, nick: user }],
      setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; }, clearTimeout,
      sysMsg: (_cid, _target, text) => notices.push(text), showToast: text => notices.push('toast: ' + text),
      wsend: frame => { frames.push(frame); Promise.resolve().then(() => server.handle(frame, ev => context.e2eHandleEvent(ev))); return true; },
    });
    context.window = context;
    context.__idb = disk.idb; context.__b = b;
    const run = code => vm.runInContext(code, context);
    run(src);
    run(`_e2eIdbOp = async (_mode, fn) => {
      const queue = [];
      const store = {
        get(key) { const r = {}; queue.push(() => { r.result = __idb.get(key); r.onsuccess?.(); }); return r; },
        put(value, key) { queue.push(() => __idb.set(key, value)); },
        delete(key) { queue.push(() => __idb.delete(key)); },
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
    _e2eWs = async (msg, stillPending) => (stillPending && !stillPending()) ? false : wsend(msg) !== false;
    _e2eIdentityDialog = async msg => { __b.dialogs.push(msg); const a = __b.answerDialogs.shift(); return a === null ? null : !!a; };
    _e2ePrompt = async (message, value) => {
      __b.prompts.push(message);
      if (/Copy this E2E recovery code/.test(message)) { __b.shownCode = value; return value; }
      if (/Paste your saved E2E recovery code/.test(message)) return __b.shownCode;
      if (/Enter your E2E recovery code/.test(message)) return __b.code;
      return null;
    };`);
    Object.assign(b, { context, run, E2E: context.E2E });
    // The vault unlock (the server's event), then the user's "unlock encrypted chats".
    b.vaultUnlock = async (pass = null) => { if (pass) run(`e2eNotePassphrase(${JSON.stringify(pass)})`);
      context.__ev = server.answers.unlock(); await run('e2eOnVaultUnlocked(__ev)'); await run('E2E._bootChain'); };
    b.unlock = async () => { await run('_e2eRunInteractive(null)'); await run('E2E._bootChain'); await settle(b); };
    b.signIn = async (pass = null) => { await b.vaultUnlock(pass); if (!b.E2E.keyReady) await b.unlock(); else await settle(b); };
    b.wrote = type => server.writes.filter(m => m.type === type);
    b.said = re => notices.some(n => re.test(n));
    return b;
  }
  // Let the writes a boot started (settings saves, bundle) reach the stand-in server.
  async function settle(b) {
    for (let i = 0; i < 40; i++) {
      await sleep(5);
      if (!b.E2E._stateSaving && !b.E2E._booting) { await sleep(5); if (!b.E2E._stateSaving && !b.E2E._booting) return; }
    }
  }

  // ── Accounts in each storage format that exists today ───────────────────────────────────
  // Contact "bob" is pinned and verified, the chat with him is on, "#secret" has a shared key.
  async function accountParts() {
    const me = await makeIdentity(), bob = await makeIdentity();
    const state = { v: 1, seq: 7, idfp: me.idfp, trust: { bob: { fp: bob.fp, ver: true, t: 1, n: 2 } },
      dm: { bob: { on: 1, n: 1 } }, ch: { '#secret': { on: 1, g: 1, n: 1 } } };
    return { me, bob, state, session: makeSession(12), chanKey: rand(32) };
  }
  // Fully upgraded (v3 keyring, everything sealed with the recovery-code key).
  // `savedAt`: when a device last saved the settings (seconds; updated devices write it at least
  // weekly). null: saved by a release from before this change.
  async function v3Account({ marked = false, savedAt = Math.floor(Date.now() / 1000) - 3600 } = {}) {
    const p = await accountParts(), master = rand(32), code = newCode();
    if (savedAt) p.state.at = savedAt;
    const keyring = await tools._e2eWrapKeyring(master.slice(), null, code, USER, marked);
    const server = makeServer({ keyring: { blob: keyring, migrated: true }, identity: await sealV3(master, 'identity', p.me.json),
      sessions: new Map([['__state__', await sealV3(master, sess('__state__'), p.state)], ['bob', await sealV3(master, sess('bob'), p.session)]]),
      channels: new Map([['#secret', await sealV3(master, chan('#secret'), { k: b64(p.chanKey), g: 1 })]]) });
    return { ...p, master, code, keyring, server };
  }
  // The oldest format: no keyring, every blob under a key the server derives.
  async function legacyAccount() {
    const p = await accountParts(), legacyKey = rand(32);
    const server = makeServer({ legacyKey, identity: await sealLegacy(legacyKey, p.me.json),
      sessions: new Map([['bob', await sealLegacy(legacyKey, p.session)]]),
      channels: new Map([['#secret', await sealLegacy(legacyKey, p.chanKey)]]) });
    return { ...p, legacyKey, server };
  }
  // The old keyring ("e2k2."): the master key is wrapped with the vault passphrase and a
  // server secret, so the server can open it; blobs are "e2e2.".
  const VAULT = 'Disposable vault passphrase';
  async function v2Keyring(oldMaster, pepper) {
    const salt = b64(rand(16));
    const kek = await tools._e2eDeriveV2Kek(VAULT, salt, 600000, pepper, USER);
    const w = b64(await tools._e2eGcmEnc(kek, oldMaster, te.encode('CryptIRC-E2E-KEYRING-v2\n' + USER)));
    const c = b64(await gcm(oldMaster, te.encode('CryptIRC-E2E-KEYCHECK-v2'), te.encode(USER)));
    return 'e2k2.' + btoa(JSON.stringify({ v: 2, it: 600000, s: salt, w, c }));
  }
  async function v2Account() {
    const p = await accountParts(), oldMaster = rand(32), pepper = b64(rand(32));
    const server = makeServer({ pepper, keyring: { blob: await v2Keyring(oldMaster, pepper), migrated: true },
      identity: await sealV2(oldMaster, 'identity', p.me.json),
      sessions: new Map([['__state__', await sealV2(oldMaster, sess('__state__'), p.state)], ['bob', await sealV2(oldMaster, sess('bob'), p.session)]]),
      channels: new Map([['#secret', await sealV2(oldMaster, chan('#secret'), { k: b64(p.chanKey), g: 1 })]]) });
    return { ...p, oldMaster, pepper, server };
  }
  const identityOf = async b => plain(await b.run('_e2ePublicIdentity(E2E.identityKeys)'));
  const allSealedV3 = server => [server.identity, ...server.sessions.values(), ...server.channels.values()].every(x => x.startsWith('e2e3.'));
  return { makeServer, browser, settle, v3Account, legacyAccount, v2Account, VAULT, tools, rand, b64, gcm, te, blobAad, sealV2, sealLegacy, chan, plain, sleep, allSealedV3 };
})();

// What the page in a real-unlock fixture holds for `slot`, and a member's line for it.
const bootMarked = (b, slot) => b.run(`typeof _e2ePskMarked === 'function' ? _e2ePskMarked(${K(slot)}) : null`);
const bootHeld = (b, name, slot) => boot.plain(b.run(`e2eTargetState(${K(name)}, { conn_id: ${K(NET)} })`)).readiness === 'psk-unconfirmed' && !!b.E2E.channelKeys[slot];
const bootRecord = (b, slot, blob) => b.run(`(async () => new TextDecoder().decode(await aesDecryptBlob(${K(blob)}, _e2eCtxChan(${K(slot)}))))()`).then(JSON.parse);
// The fixture's pages get a live line "from" `from`, written with the key page `w` holds.
async function bootLine(w, b, name, slot, from, text) {
  for (const page of [w, b]) {
    page.run(`if (!globalThis.__seen) { globalThis.__seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted'); }`);
    page.context.networks[0].network_name ??= 'ExampleNet';   // (a key without a scope of its own is bound to the network's name)
  }
  const wire = await w.run(`channelEncrypt(${K(slot)}, ${K(text)}, ${K(from)}, false, ${K(NET)})`);
  return boot.plain(await b.run(`e2eDecryptIncoming(${K(from)}, ${K(name)}, ${K(wire)}, { conn_id: ${K(NET)}, live: true, kind: 'Privmsg' }).then(r => ({ plaintext: r.plaintext, status: r.pskStatus }))`));
}
// A key that says "made under the recovery-code key" (random on an engine without the notion).
async function bootBornKey() {
  const raw = boot.rand(32);
  if (typeof boot.tools._e2ePskBornTag === 'function') raw.set(await boot.tools._e2ePskBornTag(raw), 29);
  return raw;
}
// A page that holds `raw` as the key of `slot` and nothing else (the server, or a member).
async function bootOutsider(raw, slot) {
  const page = boot.browser(boot.makeServer({}));
  await page.run(`(async () => { const raw = base64ToBytes(${K(boot.b64(raw))}); const key = await crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.keyReady = true; E2E.channelKeys[${K(slot)}] = key; E2E._chanKeyGen[${K(slot)}] = 1; })()`);
  return page;
}

test('H (real unlock): a new account\'s key carries the mark; the account\'s next new browser is released by a member\'s message', async () => {
  const server = boot.makeServer({});
  const first = boot.browser(server);
  await first.signIn();
  assert.equal(first.E2E._bootPhase, 'ready', first.errors.join('\n'));
  first.run(`_e2eShowSharedKey = async () => {}; active = { conn_id: ${K(NET)}, target: '#ops' };`);
  await first.run(`handleEncryptCommand(['keygen'], ${K(NET)}, '#ops')`);
  await boot.sleep(80);
  assert.ok(server.channels.has(SLOT), first.notices.join('\n'));
  // The same account on a new browser: recovery code only, the key comes from the server.
  const second = boot.browser(server, { code: first.shownCode });
  await second.signIn();
  await boot.sleep(120);
  assert.equal(second.E2E._bootPhase, 'ready', second.errors.join('\n'));
  assert.ok(bootHeld(second, '#ops', SLOT), 'the key is there and sending is held');
  assert.equal((await bootLine(first, second, '#ops', SLOT, 'bob', 'hello')).plaintext, 'hello');
  assert.equal(boot.plain(second.run(`e2eTargetState('#ops', { conn_id: ${K(NET)} })`)).mode, 'psk', 'released by the member\'s message');
  assert.match((await bootRecord(second, SLOT, server.channels.get(SLOT))).m, /^e2e3\./, 'the stored record carries the mark');
  assert.equal(bootMarked(first, SLOT), true);
  assert.equal(bootMarked(second, SLOT), true);
  // The settings saved by these pages name the account's nick (the own-nick rule).
  await boot.settle(first);
  const sealed = boot.plain(await first.run(`_e2eDecodeState(${K(server.sessions.get('__state__'))})`));
  assert.deepEqual(Object.keys(sealed.nk || {}), ['alice']);
});

test('H (real unlock): an old-keyring account whose key record claims the mark: the upgrade re-seals the claim, and it is no mark', async () => {
  const a = await boot.v2Account(), raw = await bootBornKey();
  const id = boot.b64(new Uint8Array(await webcrypto.subtle.digest('SHA-256', raw)));
  // Whoever can write old-format records (the server could) seals a "mark" with the old key.
  const claim = 'e2e3.' + boot.b64(await boot.gcm(a.oldMaster, boot.te.encode('{"me":[]}'), boot.blobAad('chan-made\n#secret\n1\n' + id)));
  a.server.channels.set('#secret', await boot.sealV2(a.oldMaster, boot.chan('#secret'), { k: boot.b64(raw), g: 1, m: claim }));
  const upgrading = boot.browser(a.server);
  upgrading.answerDialogs.push(true);
  await upgrading.signIn(boot.VAULT);
  await boot.sleep(120);
  assert.equal(upgrading.E2E._bootPhase, 'ready', upgrading.errors.join('\n') + upgrading.notices.join('\n'));
  assert.ok(boot.allSealedV3(a.server), 'the upgrade re-sealed every record');
  assert.ok(upgrading.E2E.channelKeys['#secret']);
  assert.notEqual(bootMarked(upgrading, '#secret'), true, 'no mark on the page that upgraded');
  // Later, on a new browser of the (now fully upgraded) account.
  const later = boot.browser(a.server, { code: upgrading.shownCode });
  await later.signIn();
  await boot.sleep(120);
  assert.equal((await bootRecord(later, '#secret', a.server.channels.get('#secret'))).m, claim, 'the claim was copied into the re-sealed record');
  assert.ok(bootHeld(later, '#secret', '#secret'));
  assert.notEqual(bootMarked(later, '#secret'), true, 'and is no mark');
  // Whoever made the record knows the key and writes a line with it.
  assert.equal((await bootLine(await bootOutsider(raw, '#secret'), later, '#secret', '#secret', 'erin', 'made by the server')).plaintext, 'made by the server');
  assert.ok(bootHeld(later, '#secret', '#secret'), 'that line does not release the hold');
});

test('H (real unlock): keys from the oldest storage format, and keys accepted through "Load old encryption data from the server?", get no mark', async () => {
  // (a) a genuine account in the oldest format, upgraded now.
  const a = await boot.legacyAccount(), raw = await bootBornKey();
  a.server.channels.set('#secret', await boot.sealLegacy(a.legacyKey, raw));
  const upgrading = boot.browser(a.server);
  upgrading.answerDialogs.push(true);
  await upgrading.signIn();
  await boot.sleep(120);
  assert.equal(upgrading.E2E._bootPhase, 'ready', upgrading.errors.join('\n') + upgrading.notices.join('\n'));
  assert.ok(upgrading.E2E.channelKeys['#secret']);
  assert.notEqual(bootMarked(upgrading, '#secret'), true);
  const later = boot.browser(a.server, { code: upgrading.shownCode });
  await later.signIn();
  await boot.sleep(120);
  assert.deepEqual(Object.keys(await bootRecord(later, '#secret', a.server.channels.get('#secret'))).sort(), ['g', 'k']);
  assert.ok(bootHeld(later, '#secret', '#secret'));
  assert.notEqual(bootMarked(later, '#secret'), true);
  assert.equal((await bootLine(await bootOutsider(raw, '#secret'), later, '#secret', '#secret', 'erin', 'made by the server')).plaintext, 'made by the server');
  assert.ok(bootHeld(later, '#secret', '#secret'), 'the server\'s line does not release it');

  // (b) an upgraded account; the server claims "not upgraded", serves a key of its own in
  // the legacy format, and this time the user presses Accept in group A's question.
  const v = await boot.v3Account(), attackerKey = boot.rand(32), serverKey = await bootBornKey();
  v.server.liar = { key: attackerKey };
  v.server.channels.set('#secret', await boot.sealLegacy(attackerKey, serverKey));
  const accepting = boot.browser(v.server, { code: v.code });
  accepting.answerDialogs.push(true, true, true);
  await accepting.signIn();
  await boot.sleep(120);
  assert.ok(accepting.dialogs.some(d => /Load old encryption data from the server\?/.test(d)), accepting.dialogs.join('\n---\n'));
  if (accepting.E2E.channelKeys['#secret']) {
    assert.notEqual(bootMarked(accepting, '#secret'), true, 'the accepted key is not marked');
    assert.equal((await bootLine(await bootOutsider(serverKey, '#secret'), accepting, '#secret', '#secret', 'erin', 'made by the server')).plaintext, 'made by the server');
    assert.notEqual(boot.plain(accepting.run(`e2eTargetState('#secret', { conn_id: ${K(NET)} })`)).mode, 'psk', 'and the server\'s line does not release it');
  }
  // What it left on the server for the account's other devices carries no mark either.
  const left = v.server.channels.get('#secret');
  if (left.startsWith('e2e3.')) {
    v.server.liar = null;
    const other = boot.browser(v.server, { code: v.code });
    await other.signIn();
    await boot.sleep(120);
    const rec = await bootRecord(other, '#secret', left);
    assert.equal(rec.m, undefined);
    if (rec.k === boot.b64(serverKey)) assert.notEqual(bootMarked(other, '#secret'), true);
  }
});
