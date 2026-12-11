// FBL group I: a device that vouches for a shared key continues to a newer record of that
// key slot only when the record says that one of this account's devices stored it.
//
//   Before: a browser that vouched for a shared-key slot by its own action (it made or
//   entered the key, or the user chose Send anyway) took over ANY newer record of that slot
//   that opened with the account's master key, without a hold. While an account was on an
//   old storage format the server could write records, and the upgrade re-seals channel
//   records byte for byte. So a record with a key of the server's choosing and a high
//   generation, stored then and shown to no page, was a valid record afterwards. Delivered
//   later it replaced the key on every vouching device, the chat said "changed on another
//   of your devices or tabs", and the server read what was sent next.
//
//   Now: a record carries `v` ("stored by this account by its own action"), a second sealed
//   blob like the mark `m`, when a key is generated, rotated, entered from its key code or
//   moved by /encrypt scope on an account in the final storage format. A vouching device
//   continues without a hold only to a record whose `v` opens. Any other newer record is
//   installed for reading, held for sending, and the user is told and decides.
//
// No servers and no browser: static/e2e.js runs in node vm contexts ("browsers", each with
// its own localStorage) against a stand-in for the account server's key slots.
// Usage: node scripts/test-e2e-fbl-I.mjs [path/to/e2e.js [path/to/app.js]]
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
const randomKey = () => Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');

// ── The account server: key slots (compare-and-swap as src/e2e.rs) and the settings slot ──
// `writes`: every key record a browser stored (to show what a step did NOT write).
function fakeServer() {
  const slots = new Map(), sessions = new Map(), devices = [], writes = [];
  const deliver = (device, ev) => setTimeout(() => device.run('e2eHandleEvent(__ev)', ev).catch(() => {}), 0);
  return {
    slots, sessions, devices, writes,
    frame(device, msg) {
      if (msg.type === 'e2e_load_channel_key') {
        deliver(device, { type:'e2e_channel_key', channel:msg.channel, blob:slots.get(msg.channel) || '', ...(msg.req ? { req:msg.req } : {}) });
      } else if (msg.type === 'e2e_store_channel_key') {
        const current = slots.get(msg.channel) || '';
        if (typeof msg.expect === 'string' && current !== msg.blob &&
            !(current ? sha(current) === msg.expect : msg.expect === '')) {
          if (msg.req) deliver(device, { type:'e2e_channel_key_stored', channel:msg.channel, req:msg.req, ok:false, conflict:current });
          return;
        }
        slots.set(msg.channel, msg.blob);
        writes.push(msg.channel);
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

// A browser. `upgraded`: the page knows the account's storage as being in the final format
// (what _e2eBoot sets once the keyring is final and nothing old is left: every current
// account); false stands for a page that is still reading old-format data. `src`: the
// engine it runs (an older release for a device that was not updated).
async function browser(server, master, { store = new Map(), state = null, nick = 'alice', upgraded = true, src = engine } = {}) {
  const notices = [], asked = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const networks = [
    { config:{ id:NET, server:'irc.example.net', port:6697, label:'Home', nick }, network_name:'ExampleNet', nick, connected:true },
    { config:{ id:NET2, server:'irc2.example.net', port:6697, label:'Home 2', nick }, network_name:'ExampleNet', nick, connected:true },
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
  const self = { context, notices, asked, store, networks, server, master, nick, upgraded, src, confirmAnswer: true };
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
// The same browser after a reload: a new page on the same localStorage, with the settings
// it had, which loads its keys the way every page start and every reconnect does (the
// list, then each record).
async function reload(d, { src = d.src } = {}) {
  const at = d.server.devices.indexOf(d);
  if (at >= 0) d.server.devices.splice(at, 1);
  const page = await browser(d.server, d.master, { store:d.store, nick:d.nick, upgraded:d.upgraded, src, state:JSON.parse(d.run('JSON.stringify(E2E.state)')) });
  await bulkLoad(page);
  return page;
}
async function bulkLoad(d) {
  await d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_list', channels:[...d.server.slots.keys()], disabled_channels:[] });
  await settle();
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
const marked = (d, slot = SLOT) => d.run(`typeof _e2ePskMarked === 'function' ? _e2ePskMarked(${K(slot)}) : null`);
const sendState = (d, target = '#ops', cid = NET) => JSON.parse(d.run(`JSON.stringify(e2eTargetState(${K(target)}, { conn_id:${K(cid)} }))`));
const held = (d, target = '#ops', cid = NET) => sendState(d, target, cid).readiness === 'psk-unconfirmed';
const sends = (d, target = '#ops', cid = NET) => sendState(d, target, cid).mode === 'psk';
const deliverKey = (d, slot, blob) => d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:slot, blob }).then(() => settle(20));
// A message "from" `from` sealed with the key `d` holds in `slot`.
const seal = (d, text, from, slot = SLOT, cid = NET) => d.run(`channelEncrypt(${K(slot)}, __ev, ${K(from)}, false, ${K(cid)})`, text);
const receive = (d, from, wire, cid = NET) => d.run(`e2eDecryptIncoming(__ev[0], '#ops', __ev[1], { conn_id:__ev[2], live:true, kind:'Privmsg' })`,
  [from, wire, cid]).then(r => ({ plaintext:r.plaintext, status:r.pskStatus }));
// What the page does with a message the user sends to #ops: the wire text when it goes out
// encrypted, '' when it would go out in clear, null when it is held.
const outgoing = (d, text = 'our plans', cid = NET) => d.run(`e2eEncryptOutgoing('#ops', __ev, ${K(cid)}, {}).then(w => typeof w === 'string' ? w : w === null ? '' : null)`, text);
const words = (d, slot = SLOT) => d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(slot)}]))).join(' '))()`);
const wordsOf = (d, keyB64) => d.run(`bytesToMnemonic(base64ToBytes(__ev)).join(' ')`, keyB64);
const addCode = async (d, code, cid = NET) => { await d.run(`handleEncryptCommand(['add', ...__ev.split(' ')], ${K(cid)}, '#ops')`, code); await settle(); };
const sendAnyway = (d, cid = NET) => d.run(`e2ePskSendAnyway('#ops', ${K(cid)})`);
const keyId = (d, keyB64) => d.run(`(async () => _e2eRawKeyId(base64ToBytes(__ev)))()`, keyB64);
const keyB64Of = (d, slot = SLOT) => d.run(`(async () => bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(slot)}]))))()`);
// The stored record of a slot as `d` (which holds the master key) reads it, and a record
// sealed with the account's master key (a what-if: only a device of the account, or the
// upgrade's re-seal of what the server wrote in an old format, makes one).
const record = (d, blob, slot = SLOT) => d.run(`(async () => { const pt = await aesDecryptBlob(__ev, _e2eCtxChan(${K(slot)})); return new TextDecoder().decode(pt); })()`, blob).then(JSON.parse);
const sealRecord = (d, rec, slot = SLOT) => d.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(slot)}))`, K(rec));
// What the browser vouches for in `slot`: this version's own record (an engine from before
// it keeps the one of 0.5.48 / 0.5.49, which this version reads once and writes along).
const ANCHORS = 'cryptirc_e2e_psk_anchor2_alice', ANCHORS_BEFORE = 'cryptirc_e2e_psk_anchor_alice';
const anchor = (d, slot = SLOT) => JSON.parse(d.store.get(ANCHORS) ?? d.store.get(ANCHORS_BEFORE) ?? '{}')[slot] ?? null;
const floor = (d, slot = SLOT) => d.run(`_e2eKnownChanGen(${K(slot)})`);
const settings = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify(E2E.state.ch[${K(slot)}] ?? null)`));
// Does the page read the installed key's record as stored by this account? (undefined on
// an engine without the notion: 0.5.49, or the tree before this group.)
const ownStored = (d, slot = SLOT) => d.run(`typeof _e2ePskOwnStored === 'function' ? _e2ePskOwnStored(${K(slot)}) : undefined`);
const said = (d, re) => d.notices.some(n => re.test(n));
const CHANGED = /The shared key for #ops was changed \(key generation (\d+)\), but this browser cannot confirm that one of your own devices did it\. Your messages are on hold, and new lines here are read with the changed key\./;
const CONTINUED = /The shared key for #ops was changed on another of your devices or tabs \(key generation (\d+)\)\. Messages now use the new key\./;

// Whoever knows the raw key (the server, for a key it chose) and nothing else of the account.
async function holderOf(keyB64, nick = 'x') {
  const page = await browser(fakeServer(), await masterKey(), { nick, upgraded:false });
  await page.run(`(async () => { const raw = base64ToBytes(__ev); const key = await crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.channelKeys[${K(SLOT)}] = key; E2E._chanKeyGen[${K(SLOT)}] = 1; })()`, keyB64);
  return page;
}
// The attack's last step, as one statement: the user writes in #ops; is the message held?
// If it went out, say whether the holder of `serverKey` (the server) can read it.
async function assertNothingForTheServer(d, serverKey, what) {
  const text = 'the plan for friday', wire = await outgoing(d, text);
  if (wire === null) return;
  const read = wire ? (await receive(await holderOf(serverKey), d.nick, wire)).plaintext : null;
  assert.fail(`ATTACK (${what}): the message was not held. ` + (wire === '' ? 'It would go out in clear.' :
    read === text ? `It was sent with the key the server chose, and the server reads it: "${read}".` : 'It was sent with the replaced key.'));
}

// A device of the account that vouches for the key of #ops by its own action:
//   'made'    it generated the key;
//   'entered' the user entered the key code a member gave them;
//   'chosen'  it got the key only from the server and the user chose Send anyway.
async function vouchingDevice(how, { upgraded = true } = {}) {
  const server = fakeServer(), master = await masterKey();
  let d;
  if (how === 'made') {
    d = await browser(server, master, { upgraded });
    await rotate(d);
  } else if (how === 'entered') {
    const member = await browser(fakeServer(), await masterKey(), { nick:'bob', upgraded });
    await rotate(member);
    d = await browser(server, master, { upgraded });
    await addCode(d, await words(member));
  } else {
    const first = await browser(server, master, { upgraded });
    await rotate(first);
    server.devices.length = 0;                     // (that device is not part of the test)
    d = await browser(server, master, { upgraded });
    await bulkLoad(d);
    assert.ok(held(d), 'a key from the server is held at first');
    assert.equal(await sendAnyway(d), true);
  }
  assert.ok(sends(d), `the device vouches for the key (${how})`);
  assert.equal(anchor(d)?.g, 1);
  return { server, master, d, id:installed(d)[1] };
}
// Two updated devices of the account that both vouch for the key of #ops (generation 1).
async function twoDevices({ upgraded = true } = {}) {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master, { upgraded });
  const phone = await browser(server, master, { upgraded });
  await rotate(laptop);
  assert.ok(held(phone), 'the phone got the key from the server');
  assert.equal(await sendAnyway(phone), true);
  assert.ok(sends(laptop) && sends(phone));
  return { server, master, laptop, phone };
}
// A page of an older release that got a key from the server: confirm it there, where that
// release asks (0.5.48 and 0.5.49 hold such a key; 0.5.47 uses it at once).
async function confirmIfHeld(d) { if (held(d)) assert.equal(await sendAnyway(d), true); assert.ok(sends(d)); }
// A device of the account on a CryptIRC from before this change rotates the key: what it
// stores is {k, g} sealed with the master key, one generation up (no `v`, no mark).
async function olderDeviceRotates(server, d, { g = null, keyB64 = randomKey() } = {}) {
  const now = await record(d, server.slots.get(SLOT));
  const blob = await sealRecord(d, { k:keyB64, g: g ?? now.g + 1 });
  server.slots.set(SLOT, blob);
  for (const page of [...server.devices]) await deliverKey(page, SLOT, blob);
  return { blob, keyB64, id: await keyId(d, keyB64), g: g ?? now.g + 1 };
}

// ── (a) The attack ───────────────────────────────────────────────────────────────────
test('I (a): a record with a key the server chose (valid under the master key, higher generation, no `v`) is not sent with by a device that vouches for the slot', async () => {
  for (const how of ['made', 'entered', 'chosen']) for (const upgraded of [true, false]) {
    const what = `${how}, ${upgraded ? 'final storage' : 'a page that does not know the storage as final'}`;
    const { server, d, id } = await vouchingDevice(how, { upgraded });
    // While the account was on an old storage format the server could write records. It
    // stored one for this channel with a key of its own and a high generation; the upgrade
    // re-sealed it byte for byte, and no page was shown it until now. (Here: sealed
    // directly; the test "through the real upgrade" below runs that path.)
    const serverKey = randomKey();
    const planted = await sealRecord(d, { k:serverKey, g:1000 });
    const before = { anchor:anchor(d), floor:floor(d), settings:settings(d) };
    assert.equal(before.floor, 1);
    d.notices.length = 0;
    await deliverKey(d, SLOT, planted);
    // The attack: before this fix the device sent the next message with the server's key.
    await assertNothingForTheServer(d, serverKey, what);
    assert.ok(held(d), `sending is held (${what})`);
    // The user is told what is true, not "Messages now use the new key".
    assert.ok(said(d, CHANGED), d.notices.join('\n'));
    assert.match(d.notices.find(n => CHANGED.test(n)), /key generation 1000.*If you changed the key yourself on a device with an older CryptIRC, choose Send anyway \(\/encrypt send-anyway\)\. If not, ask a member for the key code \(\/encrypt add\) or rotate the key \(\/encrypt rotate\)\./);
    assert.ok(!said(d, /Messages now use the new key/), 'not announced as a change by one of the account\'s devices');
    assert.match(sendState(d).reason, /^Sending in #ops waits: its shared key was changed \(key generation 1000\), but this browser cannot confirm that one of your own devices did it\./);
    // The record is installed for reading only: the server's own line opens...
    assert.equal(installed(d)[0], 1000);
    assert.equal((await receive(d, 'erin', await seal(await holderOf(serverKey), 'made by the server', 'erin'))).plaintext, 'made by the server');
    // ...and neither that line nor anything else the server delivers releases the hold.
    assert.ok(held(d));
    // What this device vouches for did not move.
    assert.deepEqual(anchor(d), before.anchor, 'the record of what this device vouches for is unchanged');
    assert.equal(anchor(d).i, id);
    assert.deepEqual(settings(d), before.settings, 'nor the sealed settings (which every other device of the account follows)');
    // After a reload the hold is still there (the server goes on serving its record), and
    // the page says so when it loads the key.
    server.slots.set(SLOT, planted);
    const again = await reload(d);
    assert.equal(installed(again)[0], 1000);
    assert.ok(held(again), `still held after a reload (${what})`);
    assert.ok(said(again, CHANGED), 'told again on the new page');
    await assertNothingForTheServer(again, serverKey, what + ', after a reload');
  }
});

// ── (b) What continues without a hold ────────────────────────────────────────────────
test('I (b): a rotation and a key-code add on another updated device continue without a hold, for keys with and without the mark', async () => {
  const { server, laptop, phone } = await twoDevices();
  // A rotation: a key with the mark, and `v`.
  phone.notices.length = 0;
  const id2 = await rotate(laptop);
  const rec2 = await record(laptop, server.slots.get(SLOT));
  assert.match(rec2.v, /^e2e3\./, 'the record says that this account stored it');
  assert.match(rec2.m, /^e2e3\./);
  assert.notEqual(rec2.v, rec2.m);
  assert.deepEqual(installed(phone), [2, id2]);
  assert.ok(sends(phone), 'the phone continues to the rotated key');
  assert.equal(ownStored(phone), 'key');
  assert.ok(said(phone, CONTINUED) && !said(phone, CHANGED), phone.notices.join('\n'));
  assert.equal(anchor(phone).g, 2, 'and vouches for it from now on');
  assert.equal(typeof await outgoing(phone), 'string');
  // A key code from a member, entered on the phone: a key made by this version (marked).
  const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
  await rotate(member);
  await addCode(phone, await words(member));
  const rec3 = await record(laptop, server.slots.get(SLOT));
  assert.equal(rec3.g, 3);
  assert.match(rec3.v, /^e2e3\./);
  assert.match(rec3.m, /^e2e3\./);
  assert.deepEqual(installed(laptop), [3, installed(member)[1]]);
  assert.ok(sends(laptop), 'the laptop continues to the key the phone entered');
  // A key code of a key WITHOUT the mark (an older key, one the member made on 0.5.49):
  // `v` says who stored the record, not where the key came from.
  const oldKey = randomKey();
  await addCode(laptop, await wordsOf(laptop, oldKey));
  const rec4 = await record(laptop, server.slots.get(SLOT));
  assert.equal(rec4.g, 4);
  assert.match(rec4.v, /^e2e3\./);
  assert.equal(rec4.m, undefined, 'no mark for a key that was not made by this version');
  assert.deepEqual(installed(phone), [4, await keyId(phone, oldKey)]);
  assert.equal(marked(phone), false);
  assert.ok(sends(phone), 'the phone continues to it all the same');
  assert.equal(anchor(phone).g, 4);
  // The same after a reload of each (the record of what they vouch for moved along).
  for (const d of [laptop, phone]) assert.ok(sends(await reload(d)));
});

test('I (b): a device that was released by a member\'s message (group H) continues only to a record that has `v` AND the mark', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  await rotate(laptop);
  const fresh = await browser(server, master);
  await bulkLoad(fresh);
  assert.ok(held(fresh));
  await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.ok(sends(fresh), 'released by a member (the key has the mark)');
  assert.equal(anchor(fresh).m, 1);
  // A rotation on the laptop: `v` and the mark. Continues.
  await rotate(laptop);
  assert.ok(sends(fresh));
  assert.equal(anchor(fresh).m, 1);
  // The laptop enters the code of an older key: `v`, but no mark. Group H's rule stays: a
  // release by a member's message does not carry over to a key the server may know.
  const oldKey = randomKey();
  await addCode(laptop, await wordsOf(laptop, oldKey));
  assert.equal(installed(fresh)[0], 3);
  assert.equal(ownStored(fresh), 'key');
  assert.ok(held(fresh), 'held: the record has `v` but no mark');
  assert.ok(sends(laptop), 'the device that entered it sends');
  // What it says there is the ordinary hold of a key without the mark: the record does show
  // that one of this account's devices stored it. (The independent review found the "cannot
  // confirm that one of your own devices did it" texts here, which was not true.)
  assert.ok(!said(fresh, CHANGED), fresh.notices.join('\n'));
  assert.ok(said(fresh, /The shared key for #ops was changed on another of your devices or tabs \(key generation 3\)\. Sending still waits on this browser \(\/encrypt send-anyway\)\./), fresh.notices.join('\n'));
  assert.match(sendState(fresh).reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\. Choose Send anyway/);
  assert.equal(fresh.run(`e2ePskHoldChanged('#ops', ${K(NET)})`), false);
  fresh.confirmAnswer = false;
  await sendAnyway(fresh);
  assert.match(fresh.asked.at(-1), /^Send in #ops with this shared key\?/);
});

// ── (c) `v` cannot be moved, forged or replaced by the mark ──────────────────────────
test('I (c): `v` of another slot, key or generation, one sealed with another key, a mark where `v` belongs and the reverse: none continues', async () => {
  const { server, master, laptop, phone } = await twoDevices();
  await rotate(laptop);
  const genuine = await record(laptop, server.slots.get(SLOT));     // { k, g:2, m, v }
  assert.ok(sends(phone));
  // A device that vouches for generation 1 (any key id) is handed `rec` as the newer record.
  const handed = async (rec, { slot = SLOT, pageOpts = {} } = {}) => {
    const s = fakeServer();
    const d = await browser(s, master, { store:new Map([[ANCHORS_BEFORE, K({ [slot]:{ g:1 } })]]), ...pageOpts });
    await deliverKey(d, slot, await sealRecord(d, rec, slot));
    assert.equal(installed(d, slot)[0], rec.g, 'the record itself opens (it is sealed with the master key in this what-if)');
    return d;
  };
  const cid = slot => slot === SLOT ? NET : NET2;
  const continues = async (rec, opts) => { const d = await handed(rec, opts); return sends(d, '#ops', cid(opts?.slot || SLOT)); };
  assert.equal(await continues(genuine), true, 'control: the record as it was stored continues');
  // Another generation, slot or key.
  assert.equal(await continues({ ...genuine, g:3 }), false, '`v` of generation 2 in a record that says 3');
  assert.equal(await continues(genuine, { slot:`@${NET2}:#ops` }), false, '`v` of another slot');
  const otherKey = await laptop.run(`(async () => (await generateChannelKey()).keyB64)()`);
  assert.equal(await continues({ ...genuine, k:otherKey }), false, '`v` of another key');
  // Sealed with another key: a genuine `v` of another account for the same slot, key and generation.
  const foreign = await browser(fakeServer(), await masterKey());
  const foreignV = await foreign.run(`_e2ePskSealOwn(${K(SLOT)}, __ev, 2)`, await keyId(laptop, genuine.k));
  assert.match(foreignV, /^e2e3\./);
  assert.equal(await continues({ ...genuine, v:foreignV }), false, '`v` made with another account\'s key');
  // The mark where `v` belongs, and `v` where the mark belongs.
  assert.equal(await continues({ k:genuine.k, g:2, m:genuine.m, v:genuine.m }), false, 'the mark is no `v`');
  const swapped = await handed({ k:genuine.k, g:2, m:genuine.v });
  assert.equal(sends(swapped), false, 'a record without `v` does not continue');
  assert.equal(marked(swapped), false, 'and `v` is no mark');
  assert.equal(ownStored(swapped), null);
  // Not a blob at all, or a damaged one.
  for (const v of [1, true, 'yes', 'e2e3.', 'e2e3.AAAA', genuine.v.slice(0, -4) + 'AAAA', { s:1 }, null])
    assert.equal(await continues({ k:genuine.k, g:2, m:genuine.m, v }), false, `a claim is not \`v\`: ${K(v)}`);
  // A page that does not know the account's storage as final (an unfinished upgrade), or
  // that reads old-format data after group A's question, does not use a genuine `v` either.
  assert.equal(await continues(genuine, { pageOpts:{ upgraded:false } }), false, 'not read on a page that is not fully upgraded');
  const accepting = await browser(fakeServer(), master, { store:new Map([[ANCHORS_BEFORE, K({ [SLOT]:{ g:1 } })]]) });
  accepting.run('E2E._preUpgradeOk = true;');
  await deliverKey(accepting, SLOT, await sealRecord(accepting, genuine));
  assert.equal(sends(accepting), false, 'not read on a page that reads old-format data');
  // And such pages write none.
  const writer = await browser(fakeServer(), master, { upgraded:false });
  await rotate(writer);
  assert.deepEqual(Object.keys(await record(writer, writer.server.slots.get(SLOT))).sort(), ['g', 'k']);
  const writer2 = await browser(fakeServer(), master);
  writer2.run('E2E._preUpgradeOk = true;');
  await rotate(writer2);
  assert.deepEqual(Object.keys(await record(writer2, writer2.server.slots.get(SLOT))).sort(), ['g', 'k']);
  // The two blobs of one record are different statements under different contexts.
  const id = await keyId(laptop, genuine.k);
  const opens = (blob, ctx) => laptop.run(`(async () => { try { await _e2eGcmDec(E2E.e2eEncKey, base64ToBytes(__ev[0].slice(5)), _e2eBlobAAD(__ev[1])); return true; } catch (_) { return false; } })()`, [blob, ctx]);
  assert.equal(await opens(genuine.v, `chan-own\n${SLOT}\n2\n${id}`), true);
  assert.equal(await opens(genuine.v, `chan-made\n${SLOT}\n2\n${id}`), false);
  assert.equal(await opens(genuine.m, `chan-made\n${SLOT}\n2\n${id}`), true);
  assert.equal(await opens(genuine.m, `chan-own\n${SLOT}\n2\n${id}`), false);
});

// ── (d) Send anyway ──────────────────────────────────────────────────────────────────
test('I (d): Send anyway releases this device only, survives a reload, and the stored record gets no `v`', async () => {
  const { server, laptop, phone } = await twoDevices();
  const change = await olderDeviceRotates(server, laptop);
  for (const d of [laptop, phone]) {
    assert.deepEqual(installed(d), [2, change.id], 'installed for reading');
    assert.ok(held(d), 'and held');
    assert.ok(said(d, CHANGED));
  }
  // Cancel: nothing changes.
  laptop.confirmAnswer = false;
  assert.equal(await sendAnyway(laptop), false);
  assert.ok(held(laptop));
  // The question says what happened and what each choice means.
  const q = laptop.asked.at(-1);
  assert.match(q, /^Send in #ops with the changed key\?/);
  assert.match(q, /The shared key for #ops was changed \(key generation 2\), and this browser cannot confirm that one of your own devices did it\./);
  assert.match(q, /this is normal if you changed the key yourself there \(rotated it, or added a key code\)/);
  assert.match(q, /If you did not change it, do not send: the server may have put a key of its own there and could read what you send with it\./);
  assert.match(q, /Send anyway applies to this browser only\. Your other devices ask too\./);
  // Send anyway on the laptop.
  const writes = server.writes.length, blob = server.slots.get(SLOT);
  laptop.confirmAnswer = true;
  assert.equal(await sendAnyway(laptop), true);
  await settle();
  assert.ok(sends(laptop), 'the laptop sends');
  assert.equal(typeof await outgoing(laptop), 'string');
  assert.deepEqual(anchor(laptop), { g:2, i:change.id });
  // The stored record is the one that was there: nothing was written, so no `v` was added.
  assert.equal(server.writes.length, writes, 'no key record was stored');
  assert.equal(server.slots.get(SLOT), blob);
  assert.deepEqual(Object.keys(await record(laptop, server.slots.get(SLOT))).sort(), ['g', 'k']);
  // The phone is a different device: it still holds, also after a reload and a reconnect.
  assert.ok(held(phone), 'the other device is not released by that click');
  await bulkLoad(phone);
  assert.ok(held(phone));
  const phone2 = await reload(phone);
  assert.ok(held(phone2), 'nor after its reload');
  assert.equal(await outgoing(phone2), null);
  // The laptop after a reload: released for good.
  const laptop2 = await reload(laptop);
  assert.deepEqual(installed(laptop2), [2, change.id]);
  assert.ok(sends(laptop2), 'the choice is remembered on this browser');
  assert.ok(!said(laptop2, CHANGED), 'and nothing is announced again');
  // The key code releases the phone for good (and writes a record with `v`, which the laptop follows).
  await addCode(phone2, await wordsOf(phone2, change.keyB64));
  assert.ok(sends(phone2));
  assert.ok(sends(await reload(phone2)));
  assert.equal(installed(laptop2)[0], 3);
  assert.ok(sends(laptop2));
  // "This device" is this browser: a second tab of it shares the record of what it vouches
  // for, so the choice made in one tab holds in the other. Another browser stays held.
  const { server: s5, laptop: tabA, phone: elsewhere } = await twoDevices();
  const tabB = await browser(s5, tabA.master, { store:tabA.store });
  await bulkLoad(tabB);
  assert.ok(sends(tabB));
  await olderDeviceRotates(s5, tabA);
  assert.ok(held(tabA) && held(tabB) && held(elsewhere));
  assert.equal(await sendAnyway(tabA), true);
  assert.ok(sends(tabA) && sends(tabB), 'both tabs of the browser where the user chose');
  assert.ok(held(elsewhere), 'not the other browser');
  // And a rotation does as well.
  const { server: s2, laptop: l2, phone: p2 } = await twoDevices();
  await olderDeviceRotates(s2, l2);
  assert.ok(held(p2));
  await rotate(p2);
  assert.ok(sends(p2) && sends(l2), 'a rotation on one device ends the hold on both');
  assert.ok(sends(await reload(p2)) && sends(await reload(l2)));
});

// ── (e) An older release as another device of the account ────────────────────────────
test('I (e): a record as a device on 0.5.49 or older writes it (no `v`): its rotation and its key-code add are held on an updated device until the user confirms', async () => {
  const { server, laptop, phone } = await twoDevices();
  // A rotation there.
  const r = await olderDeviceRotates(server, laptop);
  assert.ok(held(laptop) && held(phone));
  assert.equal((await receive(laptop, 'bob', await seal(await holderOf(r.keyB64, 'bob'), 'with the new key', 'bob'))).plaintext, 'with the new key', 'reading works at once');
  assert.equal(await sendAnyway(laptop), true);
  assert.ok(sends(laptop));
  // A key code added there (generation 3): held again, confirmed again.
  await olderDeviceRotates(server, laptop);
  assert.ok(held(laptop), 'each change by an older device asks once');
  assert.equal(await sendAnyway(laptop), true);
  assert.ok(sends(laptop));
});

test('I (e): with a real older engine as the account\'s other device (0.5.47 to 0.5.49: set E2E_OLD_JS)', { skip: !oldEngine && 'E2E_OLD_JS not set' }, async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master);
  const old = await browser(server, master, { src:oldEngine });
  const id1 = await rotate(d);
  // The older release reads the record of this version (`v` and the mark are two more fields).
  assert.deepEqual(installed(old), [1, id1], 'the older release installed the key made by this version');
  assert.match((await record(d, server.slots.get(SLOT))).v, /^e2e3\./);
  await confirmIfHeld(old);
  assert.equal((await receive(d, 'bob', await seal(old, 'from the older release', 'bob'))).plaintext, 'from the older release');
  // The older release rotates: its record has no `v`. The updated device reads with it and holds.
  d.notices.length = 0;
  const id2 = await rotate(old);
  assert.deepEqual(Object.keys(await record(d, server.slots.get(SLOT))).sort(), ['g', 'k']);
  assert.deepEqual(installed(d), [2, id2]);
  assert.ok(held(d), 'held: the browser cannot tell this from a record the server made');
  assert.ok(said(d, CHANGED), d.notices.join('\n'));
  assert.equal(await outgoing(d), null);
  assert.equal((await receive(d, 'bob', await seal(old, 'after the rotation', 'bob'))).plaintext, 'after the rotation', 'reading works');
  assert.equal(await sendAnyway(d), true);
  assert.ok(sends(d));
  const d2 = await reload(d);
  assert.ok(sends(d2), 'confirmed once, for good');
  // This version rotates: the older release continues by its own rule and sends with the new key.
  const id3 = await rotate(d2);
  assert.deepEqual(installed(old), [3, id3], 'the older release installed the rotated key');
  assert.ok(sends(old));
  assert.equal((await receive(d2, 'bob', await seal(old, 'on generation 3', 'bob'))).plaintext, 'on generation 3');
  // The older release adds a key code: held on the updated device as well.
  const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
  await rotate(member);
  await addCode(old, await words(member));
  assert.equal(installed(d2)[0], 4);
  assert.ok(held(d2));
  assert.equal(await sendAnyway(d2), true);
  assert.ok(sends(d2));
});

// ── (f) Nothing that works today holds after the update ──────────────────────────────
test('I (f): the first load after the update holds nothing that this device already used', async () => {
  // A key and a later rotation, both stored by 0.5.49 or older (no `v`), both installed on
  // this device before the update: its record of what it vouches for names generation 2.
  const server = fakeServer(), master = await masterKey();
  const maker = await browser(server, master, { upgraded:false });
  const keyB64 = randomKey(), id = await keyId(maker, keyB64);
  server.slots.set(SLOT, await sealRecord(maker, { k:keyB64, g:2 }));
  server.devices.length = 0;
  // (1) local data as 0.5.47 to 0.5.49 leave it: the record of vouched keys, with the key id.
  const withId = await browser(server, master, { store:new Map([
    [ANCHORS_BEFORE, K({ [SLOT]:{ g:2, i:id } })], ['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ [SLOT]:2 }, st:'' })]]) });
  // (2) local data from before that record existed: only the generations this browser used.
  const older = await browser(server, master, { store:new Map([['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ [SLOT]:2 }, st:'' })]]) });
  for (const d of [withId, older]) {
    await bulkLoad(d);
    assert.deepEqual(installed(d), [2, id]);
    assert.ok(sends(d), 'sends as before the update');
    assert.equal(typeof await outgoing(d), 'string');
    assert.deepEqual(d.notices, [], 'and nothing is said');
    assert.deepEqual(anchor(d), { g:2, i:id });
    // A reconnect loads every key again: still nothing.
    await bulkLoad(d);
    assert.ok(sends(d));
    assert.deepEqual(d.notices, []);
    assert.ok(sends(await reload(d)));
  }
  // (A key this device made itself with the older release, and one it confirmed with Send
  // anyway there, are in the same record: covered by (1).)
});

test('I (f): a different key of the SAME generation is refused where the settings name the key; the limit where neither they nor the browser\'s record do', async () => {
  const server = fakeServer(), master = await masterKey();
  const maker = await browser(server, master, { upgraded:false });
  const id = await keyId(maker, randomKey()), serverKey = randomKey(), serverId = await keyId(maker, serverKey);
  server.slots.set(SLOT, await sealRecord(maker, { k:serverKey, g:2 }));     // the server's own record, generation 2
  server.devices.length = 0;
  const dev = ['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ [SLOT]:2 }, st:'' })];
  const state = i => ({ v:1, seq:3, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:2, n:1, ...(i ? { i } : {}) } } });
  // The browser's record names the key (0.5.48, 0.5.49): refused.
  const withId = await browser(server, master, { store:new Map([[ANCHORS_BEFORE, K({ [SLOT]:{ g:2, i:id } })], dev]), state:state(null) });
  // Only the generation there, but the sealed settings name the key (as every account that
  // loaded the key with 0.5.47 or later has it): refused.
  const bySettings = await browser(server, master, { store:new Map([dev]), state:state(id) });
  for (const d of [withId, bySettings]) {
    await bulkLoad(d);
    assert.deepEqual(installed(d), [null, null]);
    assert.ok(said(d, /different key for #ops with the same key generation/), d.notices.join('\n'));
    assert.equal(await outgoing(d), null, 'nothing is sent');
  }
  // REMAINING LIMIT (older than this change, since 0.5.48): local data from 0.5.47 or older
  // (generation only) AND settings that never recorded the key id (last saved by 0.5.46 or
  // older). Nothing this browser has tells the two keys apart, and holding there would
  // hold every key of such a browser at its first load after the update.
  const neither = await browser(server, master, { store:new Map([dev]), state:state(null) });
  await bulkLoad(neither);
  assert.deepEqual(installed(neither), [2, serverId], 'documented limit: the first record of that generation is taken');
  assert.ok(sends(neither), 'documented limit');
});

test('I (f): what does hold after the update: a change by an older device that this device sees for the first time now', async () => {
  // The key was rotated with 0.5.49 or older while this device was away (generation 2, no
  // `v`); it still vouches for generation 1. It cannot tell this from a record the server made.
  const server = fakeServer(), master = await masterKey();
  const maker = await browser(server, master, { upgraded:false });
  const keyB64 = randomKey(), id = await keyId(maker, keyB64);
  server.slots.set(SLOT, await sealRecord(maker, { k:keyB64, g:2 }));
  server.devices.length = 0;
  const away = await browser(server, master, { store:new Map([[ANCHORS_BEFORE, K({ [SLOT]:{ g:1, i:'the-key-before' } })]]) });
  await bulkLoad(away);
  assert.deepEqual(installed(away), [2, id]);
  assert.ok(held(away));
  assert.ok(said(away, CHANGED));
  assert.equal(await sendAnyway(away), true);
  assert.ok(sends(away));
  assert.ok(sends(await reload(away)), 'asked once');
});

test('I (f): local data written by a real older engine (0.5.47 to 0.5.49: set E2E_OLD_JS): after the update the device sends as before', { skip: !oldEngine && 'E2E_OLD_JS not set' }, async () => {
  const server = fakeServer(), master = await masterKey();
  const mine = await browser(server, master, { src:oldEngine });
  const other = await browser(server, master, { src:oldEngine });
  await rotate(mine);                                  // made here under the older release
  await confirmIfHeld(other);
  const id2 = await rotate(other);                     // rotated on another device of that release
  assert.deepEqual(installed(mine), [2, id2], 'the older release followed (and, from 0.5.48, moved its record forward)');
  assert.ok(sends(mine));
  // The update: the same browser storage, this version's engine.
  for (const d of [mine, other]) {
    const updated = await reload(d, { src:engine });
    assert.deepEqual(installed(updated), [2, id2]);
    assert.ok(sends(updated), 'nothing holds');
    assert.deepEqual(updated.notices, []);
    assert.equal(typeof await outgoing(updated), 'string');
  }
});

// ── (g) A new browser ────────────────────────────────────────────────────────────────
test('I (g): a new browser is not released by `v`', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  // An unmarked key entered from its code (`v`, no mark), then a rotation (`v` and the mark).
  await addCode(laptop, await wordsOf(laptop, randomKey()));
  const fresh = await browser(server, master);
  await bulkLoad(fresh);
  assert.equal(installed(fresh)[0], 1);
  assert.equal(ownStored(fresh), 'key', 'the record carries a `v` that opens');
  assert.ok(held(fresh), 'held all the same: an old snapshot the server hands a new browser can carry a genuine `v`');
  assert.equal(anchor(fresh), null);
  assert.match(sendState(fresh).reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\. Choose Send anyway/);
  assert.ok(!said(fresh, CHANGED));
  // A newer record with `v` arrives: still nothing this browser vouches for.
  fresh.notices.length = 0;
  await rotate(laptop);
  assert.equal(installed(fresh)[0], 2);
  assert.ok(held(fresh), 'a newer record with `v` does not release a browser that vouches for nothing');
  assert.ok(!said(fresh, /Messages now use the new key/), 'and the chat does not say that messages use it');
  assert.ok(said(fresh, /changed on another of your devices or tabs \(key generation 2\)\. Sending still waits on this browser/), fresh.notices.join('\n'));
  assert.equal(await outgoing(fresh), null);
  // Group H's release is unchanged: the rotated key has the mark, a member's message releases it.
  assert.equal(marked(fresh), true);
  await receive(fresh, 'bob', await seal(laptop, 'hi', 'bob'));
  assert.ok(sends(fresh));
  // A record of unknown origin that replaces the key on a new browser: held as every key
  // there, and the chat does not say that one of the account's devices changed it.
  const other = await browser(server, master);
  await bulkLoad(other);
  other.notices.length = 0;
  await deliverKey(other, SLOT, await sealRecord(other, { k:randomKey(), g:1000 }));
  assert.ok(held(other));
  assert.ok(said(other, /The shared key for #ops was changed \(key generation 1000\)\. Sending still waits on this browser/), other.notices.join('\n'));
  assert.ok(!said(other, /on another of your devices/));
  assert.match(sendState(other).reason, /its shared key came from the server and this device can't check it yet/);
});

// ── (h) The key change (/encrypt new-recovery-code) ──────────────────────────────────
test('I (h): the key change moves `v` to the new master key with its record, and drops what is no `v`', async () => {
  const { server, master, laptop } = await twoDevices();
  await rotate(laptop);
  const blob = server.slots.get(SLOT), rec = await record(laptop, blob);
  const next = await masterKey();
  laptop.context.__next = next;
  const rekey = b => laptop.run(`_e2eRekeyRecord({ kind:'channel', name:${K(SLOT)} }, __ev, { oldKey:E2E.e2eEncKey, newKey:__next })`, b).then(r => r.blob);
  // A device under the NEW master key that vouches for generation 1 gets the re-sealed record.
  const after = async b => {
    const d = await browser(fakeServer(), next, { store:new Map([[ANCHORS_BEFORE, K({ [SLOT]:{ g:1 } })]]) });
    await deliverKey(d, SLOT, b);
    return d;
  };
  const moved = await after(await rekey(blob));
  assert.equal(installed(moved)[0], 2);
  assert.equal(ownStored(moved), 'key', '`v` opens with the new master key');
  assert.equal(marked(moved), true, 'and so does the mark');
  assert.ok(sends(moved), 'the chain continues after the key change');
  const now = await record(moved, await rekey(blob));
  assert.notEqual(now.v, rec.v, 'sealed again, not copied');
  // What was no `v` for this record under the old key is not carried over.
  const foreign = await browser(fakeServer(), await masterKey());
  const id = await keyId(laptop, rec.k);
  for (const [why, v] of [['of another generation', await laptop.run(`_e2ePskSealOwn(${K(SLOT)}, __ev, 3)`, id)],
      ['of another slot', await laptop.run(`_e2ePskSealOwn(${K(`@${NET2}:#ops`)}, __ev, 2)`, id)],
      ['made with another key', await foreign.run(`_e2ePskSealOwn(${K(SLOT)}, __ev, 2)`, id)],
      ['the mark in its place', rec.m], ['no blob', 7]]) {
    const out = await rekey(await sealRecord(laptop, { ...rec, v }));
    const d = await after(out);
    assert.equal((await record(d, out)).v, undefined, `dropped: ${why}`);
    assert.match((await record(d, out)).m, /^e2e3\./, 'the mark of the same record is kept');
    assert.equal(ownStored(d), null);
    assert.ok(held(d), `no continuation: ${why}`);
  }
  // A record without either field is sealed again as it was.
  const bare = await rekey(await sealRecord(laptop, { k:rec.k, g:2 }));
  assert.deepEqual(await record(await after(bare), bare), { k:rec.k, g:2 });
});

// ── What an unconfirmed record changes, and what it does not ─────────────────────────
test('I: an unconfirmed newer record is not written to the sealed settings and does not take the place of the chain\'s record of its generation; this browser\'s own rollback floor still applies', async () => {
  const { server, laptop, phone } = await twoDevices();
  const genuine1 = server.slots.get(SLOT);
  const before = settings(phone);
  assert.equal(floor(phone), 1);
  // A planted record of the NEXT generation. It is held, and the sealed settings, which
  // every other device of the account and every new browser follows, do not learn of it.
  const planted2 = await sealRecord(phone, { k:randomKey(), g:2 });
  await deliverKey(phone, SLOT, planted2);
  assert.equal(installed(phone)[0], 2);
  assert.ok(held(phone));
  assert.deepEqual(settings(phone), before, 'the sealed settings do not name the unconfirmed record');
  assert.equal(settings(phone).on, 1, 'the chat stays marked as encrypted');
  assert.equal(anchor(phone).g, 1, 'what this device vouches for did not move');
  // The server cannot use it to keep the account's real generation 2 out ("a different key
  // with the same key generation"): the chain's own record replaces it.
  phone.notices.length = 0;
  const id2 = await rotate(laptop);                    // generation 2, with `v`
  assert.equal((await record(laptop, server.slots.get(SLOT))).g, 2);
  assert.deepEqual(installed(phone), [2, id2], 'the chain\'s own record of that generation is taken');
  assert.ok(sends(phone), 'and the device sends with it');
  assert.ok(!said(phone, /OLDER key|different key/), phone.notices.join('\n'));
  assert.ok(said(phone, CONTINUED));
  assert.deepEqual(anchor(phone), { g:2, i:id2 });
  assert.equal(settings(phone).g, 2);
  // From there a different key for the vouched generation is refused, as always.
  await deliverKey(phone, SLOT, planted2);
  assert.deepEqual(installed(phone), [2, id2]);
  assert.ok(said(phone, /different key for #ops with the same key generation/));

  // The rollback check is unchanged. A device on 0.5.49 or older rotates to remove a member
  // (generation 3, no `v`). The updated devices hold. A server that now serves the
  // pre-rotation record again does not bring the old key back, on the page or after a reload.
  const genuine2 = server.slots.get(SLOT);
  const change = await olderDeviceRotates(server, laptop);
  assert.deepEqual(installed(phone), [3, change.id]);
  assert.ok(held(phone));
  assert.equal(floor(phone), 3, 'this browser was shown generation 3');
  assert.equal(settings(phone).g, 2, 'the settings are written by the device that made the change, not by this one');
  phone.notices.length = 0;
  for (const older of [genuine2, genuine1]) await deliverKey(phone, SLOT, older);
  assert.deepEqual(installed(phone), [3, change.id], 'an older record is refused');
  assert.ok(said(phone, /re-sent an OLDER key for .*#ops/), phone.notices.join('\n'));
  assert.ok(held(phone), 'nothing is sent with the pre-rotation key');
  server.slots.set(SLOT, genuine2);
  const reloaded = await reload(phone);
  assert.deepEqual(installed(reloaded), [null, null], 'nor after a reload');
  assert.notEqual(sendState(reloaded).mode, 'psk');
  assert.notEqual(sendState(reloaded).mode, 'none', 'and nothing goes out in clear');
  assert.equal(await outgoing(reloaded), null);
  server.slots.set(SLOT, change.blob);

  // The price of that check: this browser cannot tell a real change from a record the
  // server made. After a planted record with a high generation, the account's real records
  // below it are refused HERE (not on the account's other devices: the settings were not
  // touched) until the user adds the key code or rotates on this browser.
  const two = await twoDevices();
  const planted = await sealRecord(two.phone, { k:randomKey(), g:1000 });
  await deliverKey(two.phone, SLOT, planted);
  assert.ok(held(two.phone));
  assert.equal(floor(two.phone), 1000);
  assert.equal(floor(two.laptop), 1, 'the other device knows nothing of it');
  const next = await rotate(two.laptop);               // the account's real next key: generation 2
  assert.ok(sends(two.laptop));
  assert.equal(installed(two.phone)[0], 1000, 'refused here as older than what this browser was shown');
  assert.ok(held(two.phone), 'still held, and the hold says what to do');
  assert.match(sendState(two.phone).reason, /ask a member for the key code \(\/encrypt add\) or rotate the key \(\/encrypt rotate\)/);
  // The key code (from the other device: /encrypt share) ends it for both.
  await addCode(two.phone, await words(two.laptop));
  assert.deepEqual(installed(two.phone), [1001, next]);
  assert.ok(sends(two.phone));
  assert.deepEqual(installed(two.laptop), [1001, next], 'the other device follows: the record says that this account stored it');
  assert.ok(sends(two.laptop));
  // Send anyway on an unconfirmed record makes it what this browser vouches for.
  await deliverKey(two.phone, SLOT, await sealRecord(two.phone, { k:randomKey(), g:2000 }));
  assert.ok(held(two.phone));
  assert.equal(await sendAnyway(two.phone), true);
  assert.equal(anchor(two.phone).g, 2000);
  assert.ok(sends(two.phone));
});

test('I: REMAINING LIMIT: a planted record that reaches the sealed settings through a new browser or an older device blocks the account\'s devices; it does not make them send with it', async () => {
  const { server, laptop } = await twoDevices();
  const serverKey = randomKey();
  const planted = await sealRecord(laptop, { k:serverKey, g:1000 });
  // A new browser of the account (nothing vouched there), or a device on 0.5.49 or older,
  // is served the planted record. It holds too (or, on the older release, follows it), and
  // as before this change it writes the record's generation and key id into the settings.
  const fresh = await browser(fakeServer(), laptop.master);
  await deliverKey(fresh, SLOT, planted);
  assert.ok(held(fresh));
  const poisoned = settings(fresh);
  assert.equal(poisoned.g, 1000, 'documented limit: a browser that vouches for nothing still writes it');
  // The laptop merges those settings (as at every settings load and save).
  laptop.run('if (_e2eMergeStateInto(E2E.state, __ev)) _e2eApplyMergedState();', { v:1, seq:9, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:poisoned } });
  assert.equal(floor(laptop), 1000);
  // Denial of service: sending is blocked (never in clear, never with the planted key)...
  assert.equal(sendState(laptop).mode, 'blocked');
  assert.equal(await outgoing(laptop), null);
  // ...and when the server then delivers the planted record, it is held with the warning.
  await deliverKey(laptop, SLOT, planted);
  await assertNothingForTheServer(laptop, serverKey, 'the planted record after it reached the settings');
  assert.ok(held(laptop));
  assert.ok(said(laptop, CHANGED));
  // The way out is the one the hold names: rotate (or add the key code) on this device.
  await rotate(laptop);
  assert.equal(installed(laptop)[0], 1001);
  assert.ok(sends(laptop));
});

// ── /encrypt scope ───────────────────────────────────────────────────────────────────
test('I: /encrypt scope: the move is followed by a device that vouches for the moved key; a planted record cannot use that rule, and Send anyway plus a move releases nobody else', async () => {
  // An older key that works on all connections (one slot, "#ops"), vouched for by two devices.
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master), phone = await browser(server, master);
  const oldKey = randomKey(), oldId = await keyId(laptop, oldKey);
  server.slots.set('#ops', await sealRecord(laptop, { k:oldKey, g:1 }, '#ops'));
  for (const d of [laptop, phone]) { await bulkLoad(d); assert.equal(await sendAnyway(d), true); assert.ok(sends(d)); }
  // (1) The attack through this rule. The account moved on: a new key in this connection's
  // own slot, which both devices vouch for. The server knows the OLD key (it is from the
  // time the server could read the account's storage) and plants a record with it in the
  // connection's slot, with a high generation. Before this fix "the same key this device
  // vouches for as an any-connection key" let it through without a hold.
  const s2 = fakeServer();
  const a = await browser(s2, master, { store:new Map(laptop.store) });
  s2.slots.set('#ops', server.slots.get('#ops'));
  await bulkLoad(a);
  const newId = await rotate(a);
  assert.deepEqual(installed(a), [1, newId]);
  assert.ok(sends(a));
  const planted = await sealRecord(a, { k:oldKey, g:1000 });
  a.notices.length = 0;
  await deliverKey(a, SLOT, planted);
  await assertNothingForTheServer(a, oldKey, 'the old any-connection key planted in the connection\'s slot');
  assert.ok(held(a), 'held: nothing says that this account put the old key back');
  assert.ok(said(a, CHANGED), a.notices.join('\n'));
  // The same on a device that vouches for the old key only (it has no record for the
  // connection's slot yet).
  const b = await browser(fakeServer(), master, { store:new Map(phone.store) });
  await deliverKey(b, SLOT, planted);
  await assertNothingForTheServer(b, oldKey, 'the same, on a device with no record for the connection\'s slot');
  assert.ok(held(b));
  assert.ok(said(b, CHANGED), 'and it says that the key was changed');
  assert.match(sendState(b).reason, /its shared key was changed \(key generation 1000\), but this browser cannot confirm/);

  // (2) A genuine move on an updated device: the other device follows without a hold.
  laptop.run(`handleEncryptCommand(['scope'], ${K(NET)}, '#ops')`);
  await settle(120);
  assert.deepEqual([...server.slots.keys()], [SLOT]);
  const rec = await record(laptop, server.slots.get(SLOT));
  assert.match(rec.v, /^e2e3\./, 'the moved record says that this account moved it');
  assert.equal(rec.m, undefined);
  assert.deepEqual(installed(laptop), [1, oldId]);
  assert.ok(sends(laptop));
  assert.deepEqual(installed(phone), [1, oldId]);
  assert.equal(ownStored(phone), 'moved');
  assert.ok(sends(phone), 'the phone vouches for this very key: it follows the move');
  assert.ok(sends(await reload(phone)));

  // (3) A move says nothing to a device that does not vouch for the moved key. A new
  // browser gets a key only from the server, the user chooses Send anyway there and then
  // ties the key to the connection. Another device, which vouches for an EARLIER key of
  // that connection's slot, is not released by that. (The account's sealed settings
  // remember that slot's earlier key: generation 1, turned off since.)
  const s3 = fakeServer(), m3 = await masterKey();
  const seed = await browser(s3, m3);
  const someKey = randomKey();
  s3.slots.set('#ops', await sealRecord(seed, { k:someKey, g:1 }, '#ops'));
  s3.devices.length = 0;
  const clicker = await browser(s3, m3, { state:{ v:1, seq:4, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:0, g:1, n:2 } } } });
  await bulkLoad(clicker);
  assert.equal(await sendAnyway(clicker), true);
  const other = await browser(s3, m3, { store:new Map([[ANCHORS_BEFORE, K({ [SLOT]:{ g:1, i:'an-earlier-key-of-this-slot' } })]]) });
  clicker.run(`handleEncryptCommand(['scope'], ${K(NET)}, '#ops')`);
  await settle(120);
  assert.equal(installed(other)[0] > 1, true, 'the moved record reached the other device');
  assert.equal(ownStored(other), 'moved');
  assert.ok(held(other), 'one device\'s Send anyway, moved, does not release another device');
  assert.ok(sends(clicker));

  // The same for a device whose record of the any-connection key is from before key ids
  // were recorded (local data of 0.5.47 or older: generation only). The server's own record
  // (generation 1000) is installed there unconfirmed; another device's Send anyway and move
  // do not make it this device's choice. (Found by the independent review.)
  const s5 = fakeServer(), m5 = await masterKey();
  const seed5 = await browser(s5, m5);
  const theirKey = randomKey(), theirId = await keyId(seed5, theirKey);
  s5.slots.set('#ops', await sealRecord(seed5, { k:theirKey, g:1000 }, '#ops'));
  s5.devices.length = 0;
  const noId = await browser(s5, m5, { store:new Map([['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ '#ops':1 }, st:'' })]]) });
  await bulkLoad(noId);
  assert.equal(installed(noId, '#ops')[0], 1000);
  assert.ok(held(noId), 'the newer any-connection record is unconfirmed here');
  const clicker5 = await browser(s5, m5, { store:new Map([[ANCHORS_BEFORE, K({ '#ops':{ g:1, i:'the-key-before' } })]]) });
  await bulkLoad(clicker5);
  assert.ok(held(clicker5));
  assert.equal(await sendAnyway(clicker5), true);
  clicker5.run(`handleEncryptCommand(['scope'], ${K(NET)}, '#ops')`);
  await settle(120);
  assert.deepEqual([...s5.slots.keys()], [SLOT]);
  assert.deepEqual(installed(noId), [1, theirId], 'the moved record reached the other device');
  assert.ok(held(noId), 'and it is still held there');
  await assertNothingForTheServer(noId, theirKey, 'Send anyway and a move on another device');
  // (A device with such a record that DOES vouch for the installed any-connection key
  // follows the move as before.)
  const s6 = fakeServer(), m6 = await masterKey();
  const seed6 = await browser(s6, m6);
  s6.slots.set('#ops', await sealRecord(seed6, { k:randomKey(), g:1 }, '#ops'));
  s6.devices.length = 0;
  const sameGen = await browser(s6, m6, { store:new Map([['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ '#ops':1 }, st:'' })]]) });
  const mover = await browser(s6, m6, { store:new Map([['cryptirc_e2e_dev_alice', K({ seq:0, ep:{}, gen:{ '#ops':1 }, st:'' })]]) });
  for (const d of [sameGen, mover]) { await bulkLoad(d); assert.ok(sends(d)); }
  // (the mover's record of what it vouches for has the key id by now; give the other one none)
  for (const name of [ANCHORS, ANCHORS_BEFORE]) sameGen.store.set(name, K({ '#ops':{ g:1 } }));
  mover.run(`handleEncryptCommand(['scope'], ${K(NET)}, '#ops')`);
  await settle(120);
  assert.equal(installed(sameGen)[0], 1);
  assert.ok(sends(sameGen), 'a device that vouches for the installed any-connection key follows the move');

  // (4) A move made by a device on 0.5.49 or older has no `v`: an updated device that sees
  // it for the first time holds once.
  const s4 = fakeServer();
  const d4 = await browser(s4, master, { store:new Map([[ANCHORS_BEFORE, K({ '#ops':{ g:1, i:oldId } })]]) });
  s4.slots.set(SLOT, await sealRecord(d4, { k:oldKey, g:1 }));
  await bulkLoad(d4);
  assert.deepEqual(installed(d4), [1, oldId]);
  assert.ok(held(d4), 'held once');
  assert.equal(await sendAnyway(d4), true);
  assert.ok(sends(await reload(d4)));
});

// ── A tab that still runs an older release ───────────────────────────────────────────
test('I: a tab of this browser that still runs 0.5.48 or 0.5.49 cannot vouch for a record in the updated tab\'s name', async () => {
  const { server, d, id } = await vouchingDevice('made');
  const serverKey = randomKey(), plantedId = await keyId(d, serverKey);
  const planted = await sealRecord(d, { k:serverKey, g:1000 });
  // What this browser vouches for is written along into the record 0.5.48 and 0.5.49 use
  // (their tabs, and a server rolled back to them, keep it)...
  const shared = JSON.parse(d.store.get(ANCHORS_BEFORE) || '{}');
  if (d.store.has(ANCHORS)) assert.deepEqual(shared[SLOT], { g:1, i:id });
  // ...but what such a tab writes there is not read by this version. Such a tab, handed
  // the planted record, vouches for it by its own rule ("a newer generation is the same
  // chain") and records that. (Found by the independent review.)
  d.store.set(ANCHORS_BEFORE, K({ ...shared, [SLOT]:{ g:1000, i:plantedId } }));
  d.notices.length = 0;
  await deliverKey(d, SLOT, planted);
  await assertNothingForTheServer(d, serverKey, 'a tab on an older release vouched for the planted record');
  assert.ok(held(d));
  assert.ok(said(d, CHANGED));
  assert.deepEqual(anchor(d), { g:1, i:id }, 'this version\'s own record is untouched');
  server.slots.set(SLOT, planted);
  const again = await reload(d);
  assert.ok(held(again), 'also after a reload');
  await assertNothingForTheServer(again, serverKey, 'the same, after a reload');
});

test('I: the same with a real older engine in the other tab (0.5.47 to 0.5.49: set E2E_OLD_JS)', { skip: !oldEngine && 'E2E_OLD_JS not set' }, async () => {
  const server = fakeServer(), master = await masterKey();
  const store = new Map();
  const tabNew = await browser(server, master, { store });
  const id = await rotate(tabNew);
  const tabOld = await browser(server, master, { store, src:oldEngine });
  await bulkLoad(tabOld);
  assert.ok(sends(tabOld), 'the older tab sends with the key this browser made (the record is written along for it)');
  const serverKey = randomKey(), planted = await sealRecord(tabNew, { k:serverKey, g:1000 });
  await deliverKey(tabOld, SLOT, planted);
  assert.ok(sends(tabOld), 'the older tab takes the planted record over: that release cannot be helped');
  tabNew.notices.length = 0;
  await deliverKey(tabNew, SLOT, planted);
  await assertNothingForTheServer(tabNew, serverKey, 'an open tab on the older release took the planted record over');
  assert.ok(held(tabNew), 'the updated tab holds');
  assert.ok(said(tabNew, CHANGED));
  assert.deepEqual(anchor(tabNew), { g:1, i:id });
  // The other way round nothing is lost: what the user confirms in the updated tab also counts in the older one.
  const s2 = fakeServer(), store2 = new Map();
  const upd = await browser(s2, master, { store:store2 });
  const older = await browser(s2, master, { store:store2, src:oldEngine });
  await rotate(upd);
  assert.ok(sends(older));
});

// ── "For reading only" also holds in the middle of a send ────────────────────────────
test('I: a key record that arrives while a long message is being encrypted is not used for the rest of the message', async () => {
  const { d } = await vouchingDevice('made');
  const serverKey = randomKey();
  d.context.__planted = await sealRecord(d, { k:serverKey, g:1000 });
  // A conversation that includes an older CryptIRC: a long message goes out as many pieces,
  // encrypted one after another. The server delivers its record after the first piece.
  // (Found by the independent review: the remaining pieces were encrypted with the key that
  // was installed "for reading only".)
  d.run(`_e2eFmtOf = async () => 'old';
    globalThis.__pieces = []; const __enc = channelEncrypt; let __first = true;
    channelEncrypt = async (...a) => { const w = await __enc(...a); __pieces.push(w);
      if (__first) { __first = false; await e2eHandleEvent({ type:'e2e_channel_key', channel:${K(SLOT)}, blob:__planted }); }
      return w; };`);
  const defer = [];
  d.context.__defer = defer;
  const text = 'the plan for friday: meet at the usual place at nine and bring the documents. '.repeat(40);
  const out = await d.run(`e2eEncryptOutgoing('#ops', __ev, ${K(NET)}, { defer:__defer }).then(w => typeof w === 'string' ? w : w === null ? '' : null)`, text);
  assert.equal(installed(d)[0], 1000, 'the record arrived in the middle of the message');
  assert.equal(out, null, 'the message is held, not sent');
  assert.deepEqual(defer, [], 'no piece is handed on');
  assert.equal(d.context.__pieces.length, 1, 'nothing was encrypted after the record arrived');
  assert.match(d.run('E2E.lastBlockReason'), /Encryption changed while preparing this message\. Try sending it again\./);
  assert.ok(held(d), 'and the next try is held with the reason');
  assert.equal(await outgoing(d, text), null);
  assert.equal(d.context.__pieces.length, 1);
});

// ── The key code of an unconfirmed key ───────────────────────────────────────────────
test('I: showing the key code of a changed key that this browser cannot confirm asks first', async () => {
  const { server, laptop } = await twoDevices();
  const shown = [];
  laptop.context.__shown = shown;
  laptop.run(`_e2eShowSharedKey = async words => { __shown.push(words); };`);
  // A key this device vouches for: shown as always, no question.
  await laptop.run(`handleEncryptCommand(['share'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(shown.length, 1);
  assert.equal(laptop.asked.length, 0);
  // The server's record replaces it (unconfirmed). Giving that key's code to the members
  // would put the whole channel on a key the server knows: the user is asked first.
  const serverKey = randomKey();
  await deliverKey(laptop, SLOT, await sealRecord(laptop, { k:serverKey, g:1000 }));
  laptop.confirmAnswer = false;
  await laptop.run(`handleEncryptCommand(['share'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(shown.length, 1, 'Cancel: the code is not shown');
  assert.match(laptop.asked.at(-1), /^Show the changed key for #ops\?/);
  assert.match(laptop.asked.at(-1), /This browser cannot confirm that one of your own devices made this key\. If you did not change the key yourself, do not give this code to anyone/);
  assert.ok(said(laptop, /the key code was not shown/));
  laptop.confirmAnswer = true;
  await laptop.run(`handleEncryptCommand(['share'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(shown.length, 2, 'the user\'s own choice shows it (to compare it with a member\'s)');
  assert.equal(shown[1], await wordsOf(laptop, serverKey));
  // A new browser's held key is shown as before (comparing it with a member is the advice there).
  const fresh = await browser(server, laptop.master);
  await bulkLoad(fresh);
  fresh.context.__shown = shown;
  fresh.run(`_e2eShowSharedKey = async words => { __shown.push(words); };`);
  await fresh.run(`handleEncryptCommand(['share'], ${K(NET)}, '#ops')`);
  await settle();
  assert.equal(shown.length, 3);
  assert.equal(fresh.asked.length, 0);
  // app.js: Copy Key in the Encryption panel asks the same question.
  assert.match(app, /if\(typeof e2ePskShareCheck==='function'&&!\(await e2ePskShareCheck\(_e2ePskSlot\(name,view\.conn_id\),name\)\)\)return;/);
});

// ── What the user is told ────────────────────────────────────────────────────────────
test('I: the hold text, the composer line, the Encryption panel and /encrypt help fit a changed key', async () => {
  const { server, laptop } = await twoDevices();
  await olderDeviceRotates(server, laptop);
  assert.equal(laptop.run(`e2ePskHoldChanged('#ops', ${K(NET)})`), true);
  assert.equal(laptop.run(`e2ePskHoldEndsItself('#ops', ${K(NET)})`), false);
  assert.equal(sendState(laptop).reason,
    'Sending in #ops waits: its shared key was changed (key generation 2), but this browser cannot confirm that one of your own devices did it. ' +
    'If you changed the key yourself on a device with an older CryptIRC, choose Send anyway (/encrypt send-anyway). ' +
    'If not, ask a member for the key code (/encrypt add) or rotate the key (/encrypt rotate).');
  // A new browser keeps the texts it had.
  const fresh = await browser(server, laptop.master);
  await bulkLoad(fresh);
  assert.equal(fresh.run(`e2ePskHoldChanged('#ops', ${K(NET)})`), false);
  assert.match(sendState(fresh).reason, /its shared key came from the server and this device can't check it yet/);
  fresh.confirmAnswer = false;
  await sendAnyway(fresh);
  assert.match(fresh.asked.at(-1), /^Send in #ops with this shared key\?/);
  laptop.run(`handleEncryptCommand(['help'], ${K(NET)}, '#ops')`);
  assert.ok(said(laptop, /also asked when a shared key was changed and this browser cannot/));
  // app.js: the composer line and the Encryption panel.
  assert.match(app, /if\(phase==='psk-unconfirmed'&&typeof e2ePskHoldChanged==='function'&&e2ePskHoldChanged\(attempt\.recipient\|\|attempt\.target,attempt\.connId\)\)\s*labels\[phase\]=`Sending waits: the shared key for \$\{attempt\.recipient\|\|attempt\.target\} was changed, and this browser can't confirm that one of your own devices did it\. Choose Send anyway if you changed it yourself on a device with an older CryptIRC\. If not, add the key code a member gives you, or rotate the key\. Your draft is still here\.`/);
  assert.match(app, /heldChanged\?'Reading works\. Sending waits: this key was changed, and this browser can\\'t confirm that one of your own devices did it\. Choose Send anyway if you changed the key yourself on a device with an older CryptIRC\. If not, add the key code a member gives you, or rotate the key\.':held\?/);
});

// ── Through the real unlock ──────────────────────────────────────────────────────────
// The tests above set the page's state by hand. This one runs the engine's own unlock,
// upgrade and re-seal code (_e2eBoot, _e2eRewrapV2) against an account server as
// scripts/test-e2e-fbl-A.mjs builds it (the fixture is taken from there, through
// scripts/test-e2e-fbl-H.mjs).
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

// What the page in a real-unlock fixture holds for `slot`.
const bootMarked = (b, slot) => b.run(`typeof _e2ePskMarked === 'function' ? _e2ePskMarked(${K(slot)}) : null`);
const bootHeld = (b, name, slot) => boot.plain(b.run(`e2eTargetState(${K(name)}, { conn_id: ${K(NET)} })`)).readiness === 'psk-unconfirmed' && !!b.E2E.channelKeys[slot];
const bootRecord = (b, slot, blob) => b.run(`(async () => new TextDecoder().decode(await aesDecryptBlob(${K(blob)}, _e2eCtxChan(${K(slot)}))))()`).then(JSON.parse);

// A page that holds `rawB64` as the key of `slot` and nothing else (the server, for a key it chose).
async function bootHolder(rawB64, slot) {
  const page = boot.browser(boot.makeServer({}), { user:'mallory' });
  page.context.networks[0].network_name = 'ExampleNet';
  await page.run(`(async () => { const raw = base64ToBytes(${K(rawB64)}); const key = await crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.keyReady = true; E2E.channelKeys[${K(slot)}] = key; E2E._chanKeyGen[${K(slot)}] = 1;
    globalThis.__seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted'); })()`);
  return page;
}

test('I (a), through the real upgrade: a record the server stored under the old keyring is re-sealed by the upgrade; delivered later it is held, also when it claims `v`', async () => {
  for (const claim of [false, true]) {
    // An account on the old keyring: the server can open it, so it can write "e2e2." records.
    const a = await boot.v2Account();
    const serverKey = boot.b64(boot.rand(32));
    const serverKeyId = boot.b64(new Uint8Array(await webcrypto.subtle.digest('SHA-256', Buffer.from(serverKey, 'base64'))));
    // What it prepares: a record for the slot a key of #ops will use on this connection, with
    // a key of its own and a high generation. With `claim`: also a "stored by this account"
    // blob and a mark, sealed with the only key it has (the old one).
    const sealedClaim = async ctx => 'e2e3.' + boot.b64(await boot.gcm(a.oldMaster, boot.te.encode('{}'), boot.blobAad(`${ctx}\n${SLOT}\n1000\n${serverKeyId}`)));
    const plantedV2 = await boot.sealV2(a.oldMaster, boot.chan(SLOT), { k:serverKey, g:1000,
      ...(claim ? { v: await sealedClaim('chan-own'), m: await sealedClaim('chan-made') } : {}) });
    // It shows that record to the upgrade's re-seal pass only (the list of channel keys that
    // _e2eRewrapV2 asks for), keeps what comes back, and hides the slot from every page.
    let resealing = false, planted = plantedV2;
    const keyring = a.server.answers.keyring, handle = a.server.handle;
    a.server.answers.keyring = () => { const kr = keyring(); return resealing ? { ...kr, channels:[...kr.channels, SLOT] } : kr; };
    const channelKey = a.server.answers.channelKey;
    a.server.answers.channelKey = name => name === SLOT && resealing && !a.server.channels.has(SLOT) ? planted : channelKey(name);
    a.server.handle = async (m, reply) => {
      if (m.type === 'e2e_rewrap_blob') resealing = true;
      if (m.type === 'e2e_store_keyring') resealing = false;
      if (m.type === 'e2e_rewrap_blob' && m.slot === 'channel' && m.name === SLOT) {
        const ok = m.expect === planted;
        if (ok) planted = m.blob;
        return reply({ type:'e2e_blob_rewrapped', slot:m.slot, name:m.name, ok });
      }
      return handle(m, reply);
    };
    // The user upgrades (vault passphrase, new recovery code).
    const page = boot.browser(a.server);
    page.context.networks[0].network_name = 'ExampleNet';
    page.answerDialogs.push(true);
    await page.signIn(boot.VAULT);
    await boot.sleep(120);
    assert.equal(page.E2E._bootPhase, 'ready', page.errors.join('\n') + page.notices.join('\n'));
    assert.equal(page.E2E._fullyUpgraded, true);
    assert.match(planted, /^e2e3\./, 'the upgrade re-sealed the server\'s record with the new master key');
    assert.notEqual(planted, plantedV2);
    assert.equal(page.E2E.channelKeys[SLOT], undefined, 'no page was shown it');
    assert.equal(boot.plain(page.run(`e2eTargetState('#ops', { conn_id: ${K(NET)} })`)).mode, 'none', '#ops is an ordinary channel so far');
    // Later the user makes a key for #ops. The server never held this key in a readable form.
    page.run(`_e2eShowSharedKey = async () => {}; active = { conn_id: ${K(NET)}, target: '#ops' };`);
    await page.run(`handleEncryptCommand(['keygen'], ${K(NET)}, '#ops')`);
    await boot.sleep(80);
    assert.ok(a.server.channels.has(SLOT), page.notices.join('\n'));
    assert.equal(page.E2E._chanKeyGen[SLOT], 1);
    assert.equal(boot.plain(page.run(`e2eTargetState('#ops', { conn_id: ${K(NET)} })`)).mode, 'psk');
    const mine = boot.plain(await page.run(`_e2ePskIds.get(E2E.channelKeys[${K(SLOT)}])`));
    // Now the server delivers its record.
    page.notices.length = 0;
    await page.run(`e2eHandleEvent({ type:'e2e_channel_key', channel:${K(SLOT)}, blob:${K(planted)} })`);
    await boot.sleep(40);
    assert.equal(page.E2E._chanKeyGen[SLOT], 1000, 'it opens with the master key and is newer: installed for reading');
    if (claim) assert.match((await bootRecord(page, SLOT, planted)).v, /^e2e3\./, 'the claim was copied into the re-sealed record');
    // The attack: the user's next message.
    const wire = boot.plain(await page.run(`e2eEncryptOutgoing('#ops', 'the plan for friday', ${K(NET)}, {}).then(w => typeof w === 'string' ? w : w === null ? '' : null)`));
    if (wire !== null) {
      const server = await bootHolder(serverKey, SLOT);
      const read = wire ? boot.plain(await server.run(`e2eDecryptIncoming('alice', '#ops', ${K(wire)}, { conn_id: ${K(NET)}, live: true, kind: 'Privmsg' }).then(r => r.plaintext)`)) : null;
      assert.fail(`ATTACK (real upgrade${claim ? ', record claims `v`' : ''}): the message was not held. ` +
        (read === 'the plan for friday' ? `It was sent with the key the server chose, and the server reads it: "${read}".` : 'It went out.'));
    }
    assert.ok(bootHeld(page, '#ops', SLOT), 'sending is held');
    assert.ok(page.said(/The shared key for #ops was changed \(key generation 1000\), but this browser cannot confirm that one of your own devices did it\. Your messages are on hold, and new lines here are read with the changed key\./), page.notices.join('\n'));
    assert.ok(!page.said(/Messages now use the new key/));
    if (typeof page.context._e2ePskOwnStored === 'function') assert.equal(page.run(`_e2ePskOwnStored(${K(SLOT)})`), null, 'a claim sealed with the old key is no `v`');
    assert.notEqual(bootMarked(page, SLOT), true);
    // After a lock and an unlock of this page (memory is wiped, the keys are loaded again): still held.
    const own0 = a.server.channels.get(SLOT);
    a.server.channels.set(SLOT, planted);
    await page.run('e2eOnVaultLocked({ deviceOnly:true })');
    assert.equal(page.E2E.keyReady, false);
    page.code = page.shownCode;
    await page.signIn();
    await boot.sleep(120);
    assert.equal(page.E2E._bootPhase, 'ready', page.errors.join('\n') + page.notices.join('\n'));
    assert.equal(page.E2E._chanKeyGen[SLOT], 1000);
    assert.ok(bootHeld(page, '#ops', SLOT), 'still held after a lock and an unlock');
    assert.equal(boot.plain(await page.run(`e2eEncryptOutgoing('#ops', 'again', ${K(NET)}, {}).then(w => typeof w === 'string' ? w : w === null ? '' : null)`)), null);
    a.server.channels.set(SLOT, own0);
    // The same browser after a reload, served the planted record: still held.
    const own = a.server.channels.get(SLOT);
    a.server.channels.set(SLOT, planted);
    const again = boot.browser(a.server, { code: page.shownCode, disk: page.disk });
    again.context.networks[0].network_name = 'ExampleNet';
    await again.signIn();
    await boot.sleep(120);
    assert.equal(again.E2E._bootPhase, 'ready', again.errors.join('\n') + again.notices.join('\n'));
    assert.equal(again.E2E._chanKeyGen[SLOT], 1000);
    assert.ok(bootHeld(again, '#ops', SLOT), 'still held after a reload');
    assert.ok(again.said(/was changed \(key generation 1000\), but this browser cannot confirm/));
    // The sealed settings the account's other devices follow never named the planted record.
    await boot.settle(again);
    const sealed = boot.plain(await again.run(`_e2eDecodeState(${K(a.server.sessions.get('__state__'))})`));
    assert.equal(sealed.ch[SLOT].g, 1);
    assert.equal(sealed.ch[SLOT].i, mine);
    // What remains on THIS browser: it was shown generation 1000, and it cannot tell that
    // from a real change, so its own (older) record is refused here when the server serves
    // it again. Nothing goes out in clear, and rotating (or adding the key code) ends it.
    a.server.channels.set(SLOT, own);
    const back = boot.browser(a.server, { code: page.shownCode, disk: page.disk });
    back.context.networks[0].network_name = 'ExampleNet';
    await back.signIn();
    await boot.sleep(120);
    assert.equal(back.E2E.channelKeys[SLOT], undefined, 'the older record is refused on the browser that was shown the newer one');
    assert.ok(back.said(/re-sent an OLDER key/), back.notices.join('\n'));
    assert.equal(boot.plain(back.run(`e2eTargetState('#ops', { conn_id: ${K(NET)} })`)).mode, 'blocked', 'held, not sent in clear');
    back.run(`_e2eShowSharedKey = async () => {}; active = { conn_id: ${K(NET)}, target: '#ops' };`);
    await back.run(`handleEncryptCommand(['rotate'], ${K(NET)}, '#ops')`);
    await boot.sleep(80);
    assert.equal(back.E2E._chanKeyGen[SLOT], 1001, back.notices.join('\n'));
    assert.equal(boot.plain(back.run(`e2eTargetState('#ops', { conn_id: ${K(NET)} })`)).mode, 'psk', 'a rotation on this browser ends it');
    assert.match((await bootRecord(back, SLOT, a.server.channels.get(SLOT))).v, /^e2e3\./);
  }
});
