// Round 2, group G: shared-key (PSK) channel keys.
//   DSE-4-2 — a key this browser only got from the server is held for sending until the
//             user chooses Send anyway, or (only for a key whose record carries the mark of
//             group H, scripts/test-e2e-fbl-H.mjs) a live message from another member opens
//             with it. For a key without the mark no message releases it (FBL-4-3).
//   DSE-4-5 — new, rotated and imported keys are tied to the connection they are added on;
//             older any-connection keys keep working, get a one-time suggestion and can be
//             tied with /encrypt scope.
// No servers and no browser: static/e2e.js runs in node vm contexts ("browsers", each with its
// own localStorage) against a fake account server whose channel-key slots do the same
// compare-and-swap as src/e2e.rs. Usage: node scripts/test-e2e-r2-G.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const SLOT = `@${NET}:#ops`;
const sha = s => createHash('sha256').update(s).digest('hex');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }

// ── The account server's channel-key slots (src/main.rs) ─────────────────────────────
function fakeServer() {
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

// A browser: its own localStorage (`store`, shared to simulate a reload of the same browser).
// `upgraded`: the page knows the account's storage as being in the final format (_e2eBoot
// sets this), so the keys it makes get the mark; without it they are keys as every version
// before made them.
async function browser(server, master, { store = new Map(), state = null, confirmAnswer = true, upgraded = false } = {}) {
  const notices = [], asked = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const networks = [
    { config:{ id:NET, server:'irc.home.net', port:6697, label:'Home' }, network_name:'HomeNet', nick:'alice', connected:true },
    { config:{ id:NET2, server:'irc2.home.net', port:6697, label:'Home 2' }, network_name:'HomeNet', nick:'alice', connected:true },
  ];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto, structuredClone,
    currentUser: 'alice', setTimeout, clearTimeout,
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: '#ops' },
    networks, ws: {}, _wsReady: () => true,
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => 'alice',
    confirm: msg => { asked.push(msg); return self.confirmAnswer; },
    sysMsg: (...args) => notices.push(args.join(' | ')),
  });
  context.window = context;
  const self = { context, notices, asked, store, confirmAnswer };
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(engine);
  // Replay receipts live in IndexedDB in a browser; here a set does the same job.
  self.run(`const __seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted');`);
  context.__master = master;
  context.__state = state || { v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} };
  self.run(`E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready"; E2E._migrated = ${!!upgraded}; E2E._fullyUpgraded = ${!!upgraded};`);
  server.devices.push(self);
  return self;
}
const masterKey = () => webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
async function rotate(d, slot = SLOT) {
  return d.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    await storeChannelKey(${JSON.stringify(slot)}, key, keyB64); return _e2ePskIds.get(key); })()`);
}
const installed = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify([E2E._chanKeyGen[${JSON.stringify(slot)}] ?? null, _e2ePskIds.get(E2E.channelKeys[${JSON.stringify(slot)}]) ?? null])`));
const sendState = (d, extra = {}, target = '#ops', cid = NET) => JSON.parse(d.run(`JSON.stringify(e2eTargetState(${JSON.stringify(target)}, { conn_id:${JSON.stringify(cid)}, ...__ev }))`, extra));
const deliverKey = (d, slot, blob) => d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:slot, blob });
// A message "from" `from` sealed with the key `d` holds in `slot`, written `agoSec` ago.
async function seal(d, text, from, agoSec = 0, slot = SLOT, cid = NET) {
  return d.run(`(async () => { const real = Date.now; Date.now = () => real() - ${agoSec * 1000};
    try { return await channelEncrypt(${JSON.stringify(slot)}, __ev, ${JSON.stringify(from)}, false, ${JSON.stringify(cid)}); }
    finally { Date.now = real; } })()`, text);
}
const receive = (d, from, wire, opts = {}) => d.run(`e2eDecryptIncoming(__ev[0], '#ops', __ev[1], { conn_id:__ev[2], live:true, kind:'Privmsg', ...__ev[3] })`,
  [from, wire, opts.cid || NET, opts]).then(r => ({ plaintext:r.plaintext, status:r.pskStatus }));
const encryptOut = (d, text = 'hello') => d.run(`e2eEncryptOutgoing('#ops', __ev, ${JSON.stringify(NET)}, {}).then(w => typeof w === 'string' ? 'wire' : w === null ? 'plain' : JSON.stringify({ ...w }))`, text);

// A member's browser that created the key, and a new browser of the same account that
// only gets the key from the server. `upgraded`: the key is made with the mark.
async function memberAndNewBrowser({ upgraded = false } = {}) {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master, { upgraded });
  const id = await rotate(laptop);
  await settle();
  const fresh = await browser(server, master, { upgraded });
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  return { server, master, laptop, fresh, id };
}

// ── DSE-4-2 ──────────────────────────────────────────────────────────────────────────
test('DSE-4-2: a key a new browser only got from the server reads at once but is held for sending', async () => {
  const { laptop, fresh, id } = await memberAndNewBrowser();
  assert.equal(sendState(laptop).mode, 'psk', 'the browser that made the key sends with it');
  assert.deepEqual(installed(fresh), [1, id], 'the new browser installed the key');
  const st = sendState(fresh);
  assert.equal(st.mode, 'blocked');
  assert.equal(st.readiness, 'psk-unconfirmed');
  assert.match(st.reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\..*Send anyway/);
  assert.equal(sendState(fresh, { incoming:true }).mode, 'psk', 'receiving checks see an encrypted chat');
  assert.equal(sendState(fresh, { receivedReaction:true }).mode, 'psk', 'incoming reactions still open');
  const out = JSON.parse(await encryptOut(fresh));
  assert.equal(out.e2eBlocked, true, 'never sent, never in clear');
  assert.equal(out.readiness, 'psk-unconfirmed');
  // Reading works right away (a server-replayed copy: it opens, but does not release the hold).
  const wire = await seal(laptop, 'hi from bob', 'bob');
  assert.deepEqual(await receive(fresh, 'bob', wire, { live:false }), { plaintext:'hi from bob', status:'ready' });
  assert.equal(sendState(fresh).mode, 'blocked');
});

test('DSE-4-2: a server replaying an old consistent snapshot to a new browser cannot make it send with the old key', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master);
  const oldId = await rotate(laptop);
  await settle();
  const oldBlob = server.slots.get(SLOT);
  const oldState = JSON.parse(laptop.run('JSON.stringify(E2E.state)'));
  await rotate(laptop);          // a member was removed: generation 2
  await settle();
  // The server serves the pre-rotation settings and key blob (both genuinely sealed).
  const fresh = await browser(server, master, { state:oldState });
  await deliverKey(fresh, SLOT, oldBlob);
  assert.deepEqual(installed(fresh), [1, oldId], 'the old key is accepted for reading (nothing local says otherwise)');
  assert.equal(sendState(fresh).mode, 'blocked', 'but nothing is sent with it');
  assert.equal(JSON.parse(await encryptOut(fresh, 'secret plans')).e2eBlocked, true);
});

// The 0.5.49 rule, back for a key whose record carries the mark (group H): the server never
// held such a key in a readable form, so it cannot write the releasing message by itself.
test('DSE-4-2: for a key with the mark, only a fresh live message from another member releases the hold', async () => {
  const { server, master, laptop, fresh, id } = await memberAndNewBrowser({ upgraded:true });
  assert.match(sendState(fresh).reason, /It starts when another member writes with this key, or choose Send anyway/);
  const stillHeld = () => assert.equal(sendState(fresh).mode, 'blocked');
  assert.equal(JSON.parse(await encryptOut(fresh)).e2eBlocked, true, 'the user tried to send: held');
  // Old (10 minutes): readable, but the server could have kept it from before a rotation.
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'old', 'bob', 600))).plaintext, 'old');
  stillHeld();
  // This account's own nick (its other devices may be on an old key too).
  assert.equal((await receive(fresh, 'alice', await seal(laptop, 'mine', 'alice'))).plaintext, 'mine');
  stillHeld();
  // A server replay / history label, and a line held while locked.
  await receive(fresh, 'bob', await seal(laptop, 'replayed', 'bob'), { live:false });
  await receive(fresh, 'bob', await seal(laptop, 'held', 'bob'), { held:true });
  stillHeld();
  // A message that does not open with this key changes nothing.
  const other = await browser(fakeServer(), master, { upgraded:true });
  await rotate(other);
  assert.equal((await receive(fresh, 'bob', await seal(other, 'other key', 'bob'))).status, 'needs-key');
  stillHeld();
  assert.ok(!fresh.notices.some(n => /wrote with the shared key/.test(n)));
  // A member writing now with this key: sending starts.
  const live = await seal(laptop, 'hello now', 'bob', 5);
  assert.equal((await receive(fresh, 'bob', live)).plaintext, 'hello now');
  assert.equal(sendState(fresh).mode, 'psk');
  assert.ok(fresh.notices.some(n => /bob just wrote with the shared key for #ops\. You can send now\./.test(n)));
  assert.equal(await encryptOut(fresh), 'wire');
  // The same browser after a reload: still allowed (the confirmation is this device's anchor).
  const reloaded = await browser(server, master, { store:fresh.store, upgraded:true });
  await deliverKey(reloaded, SLOT, server.slots.get(SLOT));
  assert.deepEqual(installed(reloaded), [1, id]);
  assert.equal(sendState(reloaded).mode, 'psk');
  // A later rotation on another device continues the chain here without a new hold.
  await rotate(laptop);
  await settle();
  assert.equal(installed(reloaded)[0], 2);
  assert.equal(sendState(reloaded).mode, 'psk');
});

// FBL-4-3: for a key WITHOUT the mark (every key from before group H's version, here: the
// fixture's default) that release stays gone: whoever knows the key can write such a
// message, for a key from before the account's upgrade the server alone. The hold stays
// until the user chooses.
test('DSE-4-2 / FBL-4-3: for a key without the mark no message releases the hold, also a fresh live one from another member; Send anyway does and survives a reload', async () => {
  const { server, master, laptop, fresh, id } = await memberAndNewBrowser();
  const stillHeld = () => assert.equal(sendState(fresh).mode, 'blocked');
  assert.equal(JSON.parse(await encryptOut(fresh)).e2eBlocked, true, 'the user tried to send: held');
  // Old (10 minutes): readable, but the server could have kept it from before a rotation.
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'old', 'bob', 600))).plaintext, 'old');
  stillHeld();
  // This account's own nick (its other devices may be on an old key too).
  assert.equal((await receive(fresh, 'alice', await seal(laptop, 'mine', 'alice'))).plaintext, 'mine');
  stillHeld();
  // A server replay / history label, and a line held while locked.
  await receive(fresh, 'bob', await seal(laptop, 'replayed', 'bob'), { live:false });
  await receive(fresh, 'bob', await seal(laptop, 'held', 'bob'), { held:true });
  stillHeld();
  // A message that does not open with this key changes nothing.
  const other = await browser(fakeServer(), master);
  await rotate(other);
  assert.equal((await receive(fresh, 'bob', await seal(other, 'other key', 'bob'))).status, 'needs-key');
  stillHeld();
  assert.ok(!fresh.notices.some(n => /wrote with the shared key/.test(n)));
  // A member writing now with this key: readable, and still held.
  const live = await seal(laptop, 'hello now', 'bob', 5);
  assert.equal((await receive(fresh, 'bob', live)).plaintext, 'hello now');
  stillHeld();
  assert.equal(JSON.parse(await encryptOut(fresh)).e2eBlocked, true);
  assert.ok(!fresh.notices.some(n => /wrote with the shared key|You can send now/.test(n)));
  assert.equal(fresh.store.get('cryptirc_e2e_psk_anchor_alice') ?? '{}', '{}', 'no record that this device vouches for the key');
  // The user's own choice releases it.
  fresh.confirmAnswer = true;
  assert.equal(await fresh.run(`e2ePskSendAnyway('#ops', ${JSON.stringify(NET)})`), true);
  assert.equal(sendState(fresh).mode, 'psk');
  assert.equal(await encryptOut(fresh), 'wire');
  // The same browser after a reload: still allowed (the confirmation is this device's anchor).
  const reloaded = await browser(server, master, { store:fresh.store });
  await deliverKey(reloaded, SLOT, server.slots.get(SLOT));
  assert.deepEqual(installed(reloaded), [1, id]);
  assert.equal(sendState(reloaded).mode, 'psk');
  // A later rotation on another device continues the chain here without a new hold, when
  // its record says that a device of this account stored it (FBL group I: `v`, which a
  // page writes and reads on the account's final storage; scripts/test-e2e-fbl-I.mjs has
  // the rotation by an older device, which is held).
  for (const d of [laptop, reloaded]) d.run('E2E._migrated = true; E2E._fullyUpgraded = true;');
  await rotate(laptop);
  await settle();
  assert.equal(installed(reloaded)[0], 2);
  assert.equal(sendState(reloaded).mode, 'psk');
});

test('DSE-4-2: "Send anyway" asks once, naming the chat, and is remembered for that key', async () => {
  // A key with the mark: the question says a member's message starts it too (as in 0.5.49).
  const { fresh: auto } = await memberAndNewBrowser({ upgraded:true });
  auto.confirmAnswer = false;
  assert.equal(await auto.run(`e2ePskSendAnyway('#ops', ${JSON.stringify(NET)})`), false);
  assert.match(auto.asked[0], /ask a member to write in #ops \(sending then starts by itself\), or compare the key with them \(\/encrypt share\)/);
  assert.match(auto.asked[0], /shows that the key is in use, not that it is the newest key: after a key change, a removed member working with the server, or a member who has not added the new key yet/);
  const { server, master, fresh } = await memberAndNewBrowser();
  fresh.confirmAnswer = false;
  assert.equal(await fresh.run(`e2ePskSendAnyway('#ops', ${JSON.stringify(NET)})`), false);
  assert.equal(fresh.asked.length, 1);
  assert.match(fresh.asked[0], /^Send in #ops with this shared key\?/);
  assert.match(fresh.asked[0], /came from the server, and this device can't check that it is the key the other members use now/);
  assert.match(fresh.asked[0], /Messages that open with this key do not settle it/);   // (FBL-4-3, a key without the mark)
  assert.equal(sendState(fresh).mode, 'blocked', 'cancelled: still held');
  fresh.confirmAnswer = true;
  await fresh.run(`handleEncryptCommand(['send-anyway'], ${JSON.stringify(NET)}, '#ops')`);
  assert.equal(sendState(fresh).mode, 'psk');
  assert.ok(fresh.notices.some(n => /Messages to #ops are sent with this key from now on/.test(n)));
  const reloaded = await browser(server, master, { store:fresh.store });
  await deliverKey(reloaded, SLOT, server.slots.get(SLOT));
  assert.equal(sendState(reloaded).mode, 'psk', 'remembered on this device');
  assert.equal(reloaded.asked.length, 0);
});

test('DSE-4-2: keys made here or entered from a key code are not held; existing browsers keep sending after the update', async () => {
  const { server, master, laptop } = await memberAndNewBrowser();
  const words = await laptop.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${JSON.stringify(SLOT)}]))).join(' '))()`);
  const typed = await browser(server, master);
  await typed.run(`handleEncryptCommand(['add', ...__ev.split(' ')], ${JSON.stringify(NET)}, '#ops')`, words);
  await settle();
  assert.equal(sendState(typed).mode, 'psk', 'a key entered from its key code is vouched for');
  // A browser that used this key before the update (its device record has the generation,
  // no anchor list yet): the key the server serves keeps working.
  const store = new Map([['cryptirc_e2e_dev_alice', JSON.stringify({ seq:3, ep:{}, gen:{ [SLOT]:2 }, st:'' })]]);
  const before = await browser(server, master, { store });
  await deliverKey(before, SLOT, server.slots.get(SLOT));
  assert.equal(installed(before)[0], 2);
  assert.equal(sendState(before).mode, 'psk');
  // A brand-new browser has no record at all: held.
  const fresh = await browser(server, master);
  await deliverKey(fresh, SLOT, server.slots.get(SLOT));
  assert.equal(sendState(fresh).mode, 'blocked');
});

test('DSE-4-2: an anchor also pins the key id of its generation', async () => {
  const { laptop } = await memberAndNewBrowser();
  // This device vouched for generation 1 with its own key; the account settings are empty.
  laptop.run(`E2E.state.ch = {}`);
  const forged = await laptop.run(`(async () => { const { keyB64 } = await generateChannelKey();
    return aesEncryptBlob(new TextEncoder().encode(JSON.stringify({ k:keyB64, g:1 })), _e2eCtxChan(${JSON.stringify(SLOT)})); })()`);
  laptop.run(`delete E2E.channelKeys[${JSON.stringify(SLOT)}]; delete E2E._chanKeyGen[${JSON.stringify(SLOT)}]; E2E._chanGen = Object.create(null);`);
  await deliverKey(laptop, SLOT, forged);
  assert.equal(installed(laptop)[1], null, 'another key for the vouched generation is refused');
  assert.ok(laptop.notices.some(n => /different key .* same key generation/.test(n)));
});

// ── DSE-4-5 ──────────────────────────────────────────────────────────────────────────
test('DSE-4-5: new and rotated keys go into this connection\'s own slot; without a connection none is made', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master);
  d.run(`_e2eShowSharedKey = async () => {}`);
  await d.run(`handleEncryptCommand(['keygen'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.deepEqual([...server.slots.keys()], [SLOT]);
  await d.run(`handleEncryptCommand(['rotate'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.deepEqual([...server.slots.keys()], [SLOT]);
  assert.equal(installed(d)[0], 2);
  assert.equal(sendState(d).mode, 'psk', 'this device rotated: not held');
  assert.equal(d.run(`_e2ePskSlot('#ops', ${JSON.stringify(NET2)})`), '#ops');
  assert.equal(d.run(`!!E2E.channelKeys['#ops']`), false, 'another connection does not use it');
  // No connection: refused instead of a key for every connection.
  d.context.active = null;
  await d.run(`handleEncryptCommand(['keygen'], undefined, '#new')`);
  await settle();
  assert.ok(!server.slots.has('#new'));
  assert.ok(d.run('E2E._sysQueue').some(m => /Open the channel or chat on its network first/.test(m.text)));
});

test('DSE-4-5: tying is local only — members on another server of the same network, and older clients, read on', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master);
  await rotate(d);
  await settle();
  const wire = await seal(d, 'tied key message', 'alice');
  const env = JSON.parse(atob(wire.slice(4)));
  assert.equal(env.v, 2); assert.equal(env.a, undefined, 'bound to the network name as before (no per-connection scope on the wire)');
  // A member whose CryptIRC holds the same key for #ops on another server of HomeNet
  // (their own connection id), and one with an older any-connection key.
  const words = await d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${JSON.stringify(SLOT)}]))).join(' '))()`);
  const bob = await browser(fakeServer(), await masterKey());
  bob.run(`networks[0].nick = 'bob'; networks[1].nick = 'bob'`);
  await bob.run(`handleEncryptCommand(['add', ...__ev.split(' ')], ${JSON.stringify(NET2)}, '#ops')`, words);
  await settle();
  assert.equal((await receive(bob, 'alice', wire, { cid:NET2 })).plaintext, 'tied key message');
  const old = await browser(fakeServer(), await masterKey());
  old.run(`networks[0].nick = 'carol'`);
  await old.run(`(async () => { const { key, keyB64 } = await importChannelKeyFromWords(__ev);
    E2E.channelKeys['#ops'] = key; E2E._chanKeyGen['#ops'] = 1; await _e2eRecordPskKey(key, base64ToBytes(keyB64)); })()`, words);
  assert.equal((await receive(old, 'alice', wire)).plaintext, 'tied key message');
});

async function anyConnectionKey() {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master);
  const id = await rotate(d, '#ops');      // stored as a pre-round-2 key: one slot for every connection
  await settle();
  return { server, master, d, id };
}

test('DSE-4-5: an older any-connection key keeps working and is suggested once to be tied', async () => {
  const { server, master, d } = await anyConnectionKey();
  assert.equal(d.run(`_e2ePskSlot('#ops', ${JSON.stringify(NET)})`), '#ops');
  assert.equal(sendState(d).mode, 'psk', 'keeps working unchanged');
  sendState(d); sendState(d, {}, '#ops', NET2);
  const hints = d.notices.filter(n => /The shared key for #ops works on all your connections, not only this one \(Home\)\. To tie it to this connection, run \/encrypt scope here\./.test(n));
  assert.equal(hints.length, 1, 'suggested once');
  const reloaded = await browser(server, master, { store:d.store });
  await deliverKey(reloaded, '#ops', server.slots.get('#ops'));
  sendState(reloaded);
  assert.ok(!reloaded.notices.some(n => /works on all your connections/.test(n)), 'not again after a reload');
  // Keys tied to a connection get no suggestion.
  const tied = await browser(fakeServer(), master);
  await rotate(tied);
  await settle();
  sendState(tied);
  assert.ok(!tied.notices.some(n => /works on all your connections/.test(n)));
});

test('DSE-4-5: /encrypt scope moves the same key into this connection\'s slot; other connections stop using it', async () => {
  const { server, master, d, id } = await anyConnectionKey();
  const phone = await browser(server, master, { store:new Map(d.store) });   // another device that already used it
  await deliverKey(phone, '#ops', server.slots.get('#ops'));
  // (Pages of a current account: the moved record then says that a device of this account
  // moved it, FBL group I, which is what lets the other device follow without a hold.)
  for (const x of [d, phone]) x.run('E2E._migrated = true; E2E._fullyUpgraded = true;');
  const before = await seal(d, 'before tying', 'bob', 0, '#ops');
  d.confirmAnswer = false;
  await d.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  assert.match(d.asked[0], /^Tie the shared key for #ops to this connection \(Home\)\?/);
  assert.match(d.asked[0], /Your other connections stop using it for #ops/);
  assert.deepEqual([...server.slots.keys()], ['#ops'], 'cancelled: nothing changed');
  d.confirmAnswer = true;
  await d.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.deepEqual([...server.slots.keys()], [SLOT], 'only this connection\'s slot is left on the server');
  assert.deepEqual(installed(d), [1, id], 'the same key, in its own slot');
  assert.equal(d.run(`_e2ePskSlot('#ops', ${JSON.stringify(NET)})`), SLOT);
  assert.equal(d.run(`!!E2E.channelKeys['#ops']`), false);
  assert.equal(sendState(d).mode, 'psk', 'vouched for as before');
  assert.ok(d.notices.some(n => /The shared key for #ops is now tied to this connection \(Home\)\. The other members are not affected\./.test(n)));
  // Same messages: an old one opens, a new one is readable with the any-connection key.
  assert.equal((await receive(d, 'bob', before, { live:false })).plaintext, 'before tying');
  // The other device follows: the moved key is the one it already vouched for.
  await settle();
  assert.deepEqual(installed(phone), [1, id]);
  assert.equal(sendState(phone).mode, 'psk');
  // Repeating it says so and points at /encrypt add for using it on another connection too.
  await d.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  assert.ok(d.notices.some(n => /already tied to this connection.*\/encrypt add/.test(n)));
});

test('DSE-4-5: tying a key this device never confirmed keeps it held', async () => {
  const { server, master } = await anyConnectionKey();
  const fresh = await browser(server, master);
  await deliverKey(fresh, '#ops', server.slots.get('#ops'));
  assert.equal(sendState(fresh).mode, 'blocked');
  await fresh.run(`handleEncryptCommand(['scope'], ${JSON.stringify(NET)}, '#ops')`);
  await settle();
  assert.equal(fresh.run(`_e2ePskSlot('#ops', ${JSON.stringify(NET)})`), SLOT);
  assert.equal(sendState(fresh).mode, 'blocked', 'moving a key does not vouch for it');
});

test('DSE-4-2 / DSE-4-5: the composer explains the hold and offers Send anyway (app.js)', () => {
  const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
  assert.match(app, /'psk-unconfirmed':`Sending waits: the shared key for \$\{attempt\.recipient\|\|attempt\.target\} came from the server and can't be checked yet\./);
  assert.match(app, /phase==='psk-unconfirmed'\?'Send anyway'/);
  assert.match(app, /e2ePskSendAnyway\(attempt\.recipient\|\|attempt\.target,attempt\.connId\)/);
  assert.match(app, /data-encrypt-cmd="send-anyway"/);
  assert.match(app, /data-encrypt-cmd="scope"/);
});
