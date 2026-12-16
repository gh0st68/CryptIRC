// Round-2 audit, area 4 (shared-key channels): FB2-4-1 to FB2-4-7.
//
//   FB2-4-1  A key record with generation 2^53-1 (or 1e300) was installed and raised every
//            floor; every key the user made afterwards got a generation no anchor could hold,
//            so sending stayed held for good.
//   FB2-4-2  After the first rotation (or new key code) of a key for all connections, the
//            account's other updated devices held sending although the record carries `v`.
//   FB2-4-3  A key record the user removed (/encrypt scope, /encrypt off) was installed and
//            vouched for again when the server served it once more.
//   FB2-4-4  After this browser's clock was more than an hour ahead, every shared-key message
//            was withheld as "outside the allowed window", and nothing reset it.
//   FB2-4-5  A confirmed "Send anyway" was dropped when the same key record was loaded again
//            while the question was open.
//   FB2-4-6  The Encryption panel said "Not Encrypted — Messages are sent in plaintext" for a
//            channel whose messages are held.
//   FB2-4-7  In a chat whose settings name an earlier key without a key id, keys made or
//            rotated here never got the mark.
//
// No servers and no browser: static/e2e.js runs in node vm contexts ("browsers", each with
// its own localStorage) against a stand-in for the account server's key slots; the panel is
// the real _showEncryptPanel cut out of static/app.js.
// Usage: node scripts/test-e2e-fb2-L.mjs [path/to/e2e.js [path/to/app.js]]
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const SLOT = `@${NET}:#ops`, SLOT2 = `@${NET2}:#ops`, ANY = '#ops';
const K = JSON.stringify;
const sha = s => createHash('sha256').update(s).digest('hex');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }
const randomKey = () => Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');
const BIG = 2 ** 53 - 1;

// ── The account server: key slots (compare-and-swap as src/e2e.rs) ────────────────────
// `lie`: names it keeps listing and serving although they were deleted (a lying server).
function fakeServer() {
  const slots = new Map(), devices = [], writes = [], deleted = new Map();
  const deliver = (device, ev) => setTimeout(() => device.run('e2eHandleEvent(__ev)', ev).catch(() => {}), 0);
  const self = {
    slots, devices, writes, deleted, lie: false,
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
        if (slots.has(msg.channel)) deleted.set(msg.channel, slots.get(msg.channel));
        slots.delete(msg.channel);
        deliver(device, { type:'e2e_key_deleted', req:msg.req, ok:true });
      } else if (msg.type === 'e2e_load_session') {
        deliver(device, { type:'e2e_session', partner:msg.partner, req:msg.req, blob:'' });
      } else if (msg.type === 'e2e_store_session') {
        deliver(device, { type:'e2e_session_committed', partner:msg.partner, req:msg.req, ok:true });
      }
    },
  };
  return self;
}

// ── A small in-memory IndexedDB object store (IDB key order: number < string < array) ──
// (from scripts/test-e2e-dse-B.mjs: the replay receipts' real admission code runs on it)
function cmp(a, b) {
  const rank = v => typeof v === 'number' ? 1 : typeof v === 'string' ? 3 : 5;
  if (rank(a) !== rank(b)) return rank(a) - rank(b);
  if (Array.isArray(a)) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) { const c = cmp(a[i], b[i]); if (c) return c; }
    return a.length - b.length;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}
function fakeIdb() {
  let data = [];
  const inRange = (k, r) => {
    if (!r || typeof r !== 'object' || Array.isArray(r) || !('lower' in r)) return cmp(k, r) === 0;
    const lo = cmp(k, r.lower), hi = cmp(k, r.upper);
    return (r.lowerOpen ? lo > 0 : lo >= 0) && (r.upperOpen ? hi < 0 : hi <= 0);
  };
  const op = (mode, fn) => new Promise((resolve, reject) => {
    const snapshot = data.map(e => [...e]);
    let pending = 0, aborted = false, done = false;
    const finish = () => { if (!pending && !done && !aborted) { done = true; resolve(first ? first.result : undefined); } };
    const request = compute => {
      const req = { result: undefined, onsuccess: null };
      pending++;
      setTimeout(() => {
        if (aborted) return;
        try { req.result = compute(); } catch (e) { aborted = true; data = snapshot; reject(e); return; }
        req.onsuccess?.();
        pending--;
        setTimeout(finish, 0);
      }, 0);
      return req;
    };
    const find = k => data.findIndex(([key]) => cmp(key, k) === 0);
    const put = (v, k) => { const i = find(k); if (i >= 0) data[i][1] = v; else { data.push([k, v]); data.sort((x, y) => cmp(x[0], y[0])); } return k; };
    const store = {
      transaction: { abort() { aborted = true; data = snapshot; reject(Object.assign(new Error('aborted'), { intentional:true })); }, commit() {} },
      get: k => request(() => { const i = find(k); return i < 0 ? undefined : data[i][1]; }),
      getKey: k => request(() => find(k) < 0 ? undefined : k),
      put: (v, k) => request(() => put(v, k)),
      add: (v, k) => request(() => { if (find(k) >= 0) throw new Error('ConstraintError'); return put(v, k); }),
      delete: r => request(() => { data = data.filter(([k]) => !inRange(k, r)); }),
      count: r => request(() => data.filter(([k]) => inRange(k, r)).length),
      openCursor: r => {
        let at = null;
        const req = request(() => next());
        const next = () => {
          const e = data.find(([k]) => inRange(k, r) && (at === null || cmp(k, at) > 0));
          if (!e) return null;
          at = e[0];
          return { key: e[0], value: e[1], delete: () => { data = data.filter(([k]) => cmp(k, e[0]) !== 0); },
            continue: () => { pending++; setTimeout(() => { if (aborted) return; req.result = next(); req.onsuccess?.(); pending--; setTimeout(finish, 0); }, 0); } };
        };
        return req;
      },
    };
    const first = fn(store);
  });
  return { op, get: k => data.find(([key]) => cmp(key, k) === 0)?.[1] };
}

// A browser. `upgraded`: the page knows the account's storage as final (every current
// account). `receipts`: run the real replay receipts (on the in-memory store above) instead
// of a stand-in.
async function browser(server, master, { store = new Map(), state = null, nick = 'alice', upgraded = true, receipts = false } = {}) {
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
  const self = { context, notices, asked, store, networks, server, master, nick, upgraded, confirmAnswer: true };
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(engine);
  if (receipts) {
    self.idb = fakeIdb();
    context.__idb = self.idb.op;
    context.IDBKeyRange = { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) };
    self.run('_e2eIdbOp = (mode, fn) => __idb(mode, fn); _e2eShowSharedKey = async () => {};');
  } else {
    self.run(`const __seen = new Set(); _e2ePskAdmitLive = async id => __seen.has(id) ? 'duplicate' : (__seen.add(id), 'accepted'); _e2eShowSharedKey = async () => {};`);
  }
  context.__master = master;
  context.__state = state || { v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} };
  self.run(`E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready"; E2E._migrated = ${!!upgraded}; E2E._fullyUpgraded = ${!!upgraded};`);
  server.devices.push(self);
  return self;
}
// The same browser after a reload (the settings it had; keys loaded as at every page start).
async function reload(d) {
  const at = d.server.devices.indexOf(d);
  if (at >= 0) d.server.devices.splice(at, 1);
  const page = await browser(d.server, d.master, { store:d.store, nick:d.nick, upgraded:d.upgraded, state:JSON.parse(d.run('JSON.stringify(E2E.state)')) });
  await bulkLoad(page);
  return page;
}
async function bulkLoad(d) {
  await d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_list', channels:[...d.server.slots.keys()], disabled_channels:[] });
  await settle();
}
const masterKey = () => webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
async function rotate(d, slot = SLOT) {
  const id = await d.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    await storeChannelKey(${K(slot)}, key, keyB64); return _e2ePskIds.get(key); })()`);
  await settle();
  return id;
}
const cmd = async (d, args, cid = NET, target = '#ops') => { await d.run(`handleEncryptCommand(__ev, ${K(cid)}, ${K(target)})`, args); await settle(120); };
const installed = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify([E2E._chanKeyGen[${K(slot)}] ?? null, _e2ePskIds.get(E2E.channelKeys[${K(slot)}]) ?? null])`));
const marked = (d, slot = SLOT) => d.run(`_e2ePskMarked(${K(slot)})`);
const sendState = (d, target = '#ops', cid = NET) => JSON.parse(d.run(`JSON.stringify(e2eTargetState(${K(target)}, { conn_id:${K(cid)} }))`));
const held = (d, target = '#ops', cid = NET) => sendState(d, target, cid).readiness === 'psk-unconfirmed';
const sends = (d, target = '#ops', cid = NET) => sendState(d, target, cid).mode === 'psk';
const deliverKey = (d, slot, blob) => d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:slot, blob }).then(() => settle(20));
const seal = (d, text, from, slot = SLOT, cid = NET) => d.run(`channelEncrypt(${K(slot)}, __ev, ${K(from)}, false, ${K(cid)})`, text);
const receive = (d, from, wire, cid = NET) => d.run(`e2eDecryptIncoming(__ev[0], '#ops', __ev[1], { conn_id:__ev[2], live:true, kind:'Privmsg' })`,
  [from, wire, cid]).then(r => ({ plaintext:r.plaintext, status:r.pskStatus }));
const outgoing = (d, text = 'our plans', cid = NET) => d.run(`e2eEncryptOutgoing('#ops', __ev, ${K(cid)}, {}).then(w => typeof w === 'string' ? w : w === null ? '' : null)`, text);
const words = (d, slot = SLOT) => d.run(`(async () => bytesToMnemonic(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(slot)}]))).join(' '))()`);
const wordsOf = (d, keyB64) => d.run(`bytesToMnemonic(base64ToBytes(__ev)).join(' ')`, keyB64);
const addCode = (d, code, cid = NET) => cmd(d, ['add', ...code.split(' ')], cid);
const sendAnyway = (d, cid = NET) => d.run(`e2ePskSendAnyway('#ops', ${K(cid)})`);
const keyId = (d, keyB64) => d.run(`(async () => _e2eRawKeyId(base64ToBytes(__ev)))()`, keyB64);
const record = (d, blob, slot = SLOT) => d.run(`(async () => { const pt = await aesDecryptBlob(__ev, _e2eCtxChan(${K(slot)})); return new TextDecoder().decode(pt); })()`, blob).then(JSON.parse);
const sealRecord = (d, rec, slot = SLOT) => d.run(`aesEncryptBlob(new TextEncoder().encode(__ev), _e2eCtxChan(${K(slot)}))`, typeof rec === 'string' ? rec : K(rec));
const ANCHORS = 'cryptirc_e2e_psk_anchor2_alice', DEV = 'cryptirc_e2e_dev_alice';
const anchor = (d, slot = SLOT) => JSON.parse(d.store.get(ANCHORS) ?? '{}')[slot] ?? null;
const floor = (d, slot = SLOT) => d.run(`_e2eKnownChanGen(${K(slot)})`);
const settings = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify(E2E.state.ch[${K(slot)}] ?? null)`));
const said = (d, re) => d.notices.some(n => re.test(n));
// What another device learns at its next settings load (the merge a re-sync does).
const syncSettings = (from, to) => to.run('_e2eMergeStateInto(E2E.state, __ev); _e2eApplyMergedState();', JSON.parse(from.run('JSON.stringify(E2E.state)')));
// Whoever knows the raw key (the server, for a key it knows) and nothing else of the account.
async function holderOf(keyB64, nick = 'x', slot = SLOT) {
  const page = await browser(fakeServer(), await masterKey(), { nick, upgraded:false });
  await page.run(`(async () => { const raw = base64ToBytes(__ev); const key = await crypto.subtle.importKey('raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.channelKeys[${K(slot)}] = key; E2E._chanKeyGen[${K(slot)}] = 1; })()`, keyB64);
  return page;
}
async function assertNothingForTheServer(d, serverKey, what, cid = NET) {
  const text = 'the plan for friday', wire = await outgoing(d, text, cid);
  if (wire === null) return;
  const read = wire ? (await receive(await holderOf(serverKey, 'x', cid === NET ? SLOT : SLOT2), d.nick, wire, cid)).plaintext : null;
  assert.fail(`ATTACK (${what}): the message was not held. ` + (wire === '' ? 'It would go out in clear.' :
    read === text ? `It was sent with a key the server knows, and the server reads it: "${read}".` : 'It was sent with the replaced key.'));
}
// Two updated devices of the account that both vouch for the key of #ops on NET (generation 1).
async function twoDevices() {
  const server = fakeServer(), master = await masterKey();
  const laptop = await browser(server, master), phone = await browser(server, master);
  await rotate(laptop);
  assert.equal(await sendAnyway(phone), true);
  assert.ok(sends(laptop) && sends(phone));
  return { server, master, laptop, phone };
}
// Two updated devices that both vouch for an older key "for all connections" (slot #ops).
// `noId`: their record of it is from a release before key ids were recorded (0.5.47 or older).
async function twoDevicesAnyConn({ noId = false } = {}) {
  const server = fakeServer(), master = await masterKey();
  const seed = await browser(server, master);
  const oldKey = randomKey(), oldId = await keyId(seed, oldKey);
  server.slots.set(ANY, await sealRecord(seed, { k:oldKey, g:1 }, ANY));
  server.devices.length = 0;
  const mk = () => browser(server, master, noId ? { store:new Map([[DEV, K({ seq:0, ep:{}, gen:{ [ANY]:1 }, st:'' })]]) } : {});
  const laptop = await mk(), phone = await mk();
  for (const d of [laptop, phone]) {
    await bulkLoad(d);
    if (!noId) assert.equal(await sendAnyway(d), true);
    assert.ok(sends(d) && sends(d, '#ops', NET2), 'the device sends with the key for all connections');
  }
  return { server, master, laptop, phone, oldKey, oldId };
}

// ── FB2-4-1 ──────────────────────────────────────────────────────────────────────────
test('FB2-4-1: a key record with generation 2^53-1 or 1e300 is refused and raises nothing; the user\'s next key works on every device', async () => {
  for (const bad of [BIG, 1e300, 2 ** 53 + 2]) {
    const { server, laptop, phone } = await twoDevices();
    const id1 = installed(laptop)[1];
    // The prepared record: sealed with the master key (the old-format era, re-sealed byte for
    // byte at the upgrade), a key of the server's choosing, an enormous generation.
    const serverKey = randomKey();
    const planted = await sealRecord(laptop, `{"k":"${serverKey}","g":${bad === 1e300 ? '1e300' : String(bad)}}`);
    server.slots.set(SLOT, planted);
    for (const d of [laptop, phone]) { d.notices.length = 0; await deliverKey(d, SLOT, planted); }
    const before = { floor:floor(phone), installed:installed(phone), settings:settings(phone)?.g };
    // The documented way on (rotate the key): before this fix the new key got generation
    // 2^53 (or 1e300 again), which nothing can vouch for, and stayed held for good.
    const id2 = await rotate(laptop);
    assert.ok(sends(laptop), `the user's own new key is not held (${bad})`);
    assert.deepEqual(installed(laptop), [2, id2], `the user's rotation gets generation 2 (${bad})`);
    assert.deepEqual(installed(phone), [2, id2]);
    assert.ok(sends(phone), 'and the account\'s other device continues to it');
    assert.ok(sends(await reload(laptop)));
    // The prepared record was refused: not installed, no floor raised, not in the settings.
    assert.deepEqual(before, { floor:1, installed:[1, id1], settings:1 }, `the record of generation ${bad} raised nothing`);
    for (const d of [laptop, phone]) assert.ok(said(d, /the server sent an invalid key for @.*#ops \(not the key stored for this channel\) — ignored/), d.notices.join('\n'));
  }
});

test('FB2-4-1: a record at the bound is taken as before, and the user\'s rotation still goes above it; above the bound only the account\'s own record counts', async () => {
  const MAX = 2 ** 31;
  const { server, laptop, phone } = await twoDevices();
  const serverKey = randomKey();
  // At the bound: a record without `v` is installed for reading and held (group I's rule).
  const atMax = await sealRecord(laptop, { k:serverKey, g:MAX });
  server.slots.set(SLOT, atMax);
  for (const d of [laptop, phone]) await deliverKey(d, SLOT, atMax);
  assert.equal(installed(laptop)[0], MAX);
  assert.ok(held(laptop) && held(phone));
  await assertNothingForTheServer(laptop, serverKey, 'record at the bound');
  // The user rotates: generation MAX + 1, with `v`. Every updated device takes it.
  const id = await rotate(laptop);
  assert.deepEqual(installed(laptop), [MAX + 1, id]);
  assert.ok(sends(laptop), 'the rotation above the bound is not held');
  assert.deepEqual(installed(phone), [MAX + 1, id]);
  assert.ok(sends(phone), 'the other device continues to it');
  const again = await reload(phone);
  assert.deepEqual(installed(again), [MAX + 1, id]);
  assert.ok(sends(again), 'also after a reload (the record is read again with its `v`)');
  // Above the bound, a record without `v` is refused (and raises nothing).
  const above = await sealRecord(laptop, { k:randomKey(), g:MAX + 5 });
  await deliverKey(laptop, SLOT, above);
  assert.deepEqual(installed(laptop), [MAX + 1, id]);
  assert.equal(floor(laptop), MAX + 1);
  assert.ok(sends(laptop));
  // A store never writes a record the devices would refuse: a page that cannot write `v`
  // (not fully upgraded) refuses to store above the bound, and says why.
  laptop.run('E2E._fullyUpgraded = false');
  const r = await laptop.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    try { await storeChannelKey(${K(SLOT)}, key, keyB64); return 'stored'; } catch (e) { return e.message; } })()`);
  assert.match(r, /^The key could not be saved here: this chat's key number is high, and this page cannot mark the key as stored by you\. Reload the page and try again\. Nothing was changed\.$/);
  assert.deepEqual(installed(laptop), [MAX + 1, id]);
});

test('FB2-4-1: an account whose settings and device record already hold 2^53-1 (from before this check) goes on with its next key; its settings never go down', async () => {
  const server = fakeServer(), master = await masterKey();
  // What the attack left: the prepared record in the slot, its generation in the sealed
  // settings (a device without an anchor wrote it) and in this browser's own record; the
  // record of what this browser vouches for is still the account's key of generation 1.
  const seed = await browser(fakeServer(), master);
  const id1 = 'the-key-of-generation-1';
  const planted = await sealRecord(seed, { k:randomKey(), g:BIG });
  server.slots.set(SLOT, planted);
  const state = { v:1, seq:7, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:BIG, n:4, i:'the-planted-key' } } };
  const store = () => new Map([[DEV, K({ seq:0, ep:{}, gen:{ [SLOT]:BIG }, st:'' })], [ANCHORS, K({ [SLOT]:{ g:1, i:id1 } })]]);
  const laptop = await browser(server, master, { store:store(), state:structuredClone(state) });
  const phone = await browser(server, master, { store:store(), state:structuredClone(state) });
  const checkpoint = JSON.parse(laptop.run('JSON.stringify(_e2eStateCheckpoint(E2E.state))'));
  for (const d of [laptop, phone]) await bulkLoad(d);
  const before = { installed:installed(laptop)[0], floor:floor(laptop) };
  // The way on: a new key. Before this check it got generation 2^53 and stayed held.
  await cmd(laptop, ['rotate']);
  const [g, id] = installed(laptop);
  assert.ok(sends(laptop), 'the user\'s own new key is used');
  assert.equal(g, 2, 'the new key gets a sane generation');
  assert.deepEqual(before, { installed:null, floor:1 }, 'the prepared record was not installed; floors outside the range count as none');
  assert.equal(typeof await outgoing(laptop), 'string');
  assert.deepEqual(installed(phone), [2, id]);
  assert.ok(sends(phone), 'the other device continues to it');
  // The sealed settings never go down (the browser's checkpoint follows them); the value
  // outside the range simply stays unused.
  assert.equal(settings(laptop).g, BIG);
  assert.equal(laptop.run('_e2eStateFollows(__ev, _e2eStateCheckpoint(E2E.state))', checkpoint), true, 'the settings still follow the saved checkpoint');
  assert.equal(JSON.parse(laptop.store.get(DEV)).gen[SLOT], 2, 'the browser\'s own record holds the new generation');
  const later = await reload(laptop);
  assert.ok(sends(later), 'and after a reload');
});

// ── FB2-4-2 ──────────────────────────────────────────────────────────────────────────
const ANY_CHANGED = /The shared key for #ops on this connection was changed on another of your devices or tabs\. Messages here now use the new key; your other connections still use the old one\./;
test('FB2-4-2: a rotation, a key-code add and /encrypt scope of a key for all connections on one updated device continue on the account\'s other updated devices', async () => {
  for (const noId of [false, true]) {
    const what = noId ? 'a record from before key ids' : 'a record with key id';
    const { server, laptop, phone, oldId } = await twoDevicesAnyConn({ noId });
    // (1) A rotation on the laptop, on NET: the new key goes into NET's own slot.
    phone.notices.length = 0;
    await cmd(laptop, ['rotate']);
    const [g1, id1] = installed(laptop);
    const rec = await record(laptop, server.slots.get(SLOT));
    assert.match(rec.v, /^e2e3\./);
    assert.deepEqual(installed(phone), [g1, id1], 'the phone has the new key');
    assert.ok(sends(phone), `the phone continues to the rotated key without a hold (${what})`);
    assert.equal(typeof await outgoing(phone), 'string');
    assert.ok(said(phone, ANY_CHANGED), phone.notices.join('\n'));
    assert.ok(!said(phone, /Channel encryption active for #ops/), 'one line, not two');
    // Its other connection keeps the key for all connections (as on the laptop).
    assert.deepEqual(installed(phone, ANY)[1], oldId);
    assert.ok(sends(phone, '#ops', NET2));
    // (2) A key code entered on the phone, on NET2 (a key from a member).
    const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
    await rotate(member, SLOT2);
    laptop.notices.length = 0;
    await addCode(phone, await words(member, SLOT2), NET2);
    assert.deepEqual(installed(laptop, SLOT2), installed(member, SLOT2).map((x, i) => i ? x : installed(laptop, SLOT2)[0]));
    assert.ok(sends(laptop, '#ops', NET2), `the laptop continues to the key the phone entered on the other connection (${what})`);
    assert.ok(said(laptop, ANY_CHANGED));
    // (3) The next rotation of a key that is tied to its connection: rule 2a, as before.
    const id3 = await rotate(laptop);
    assert.deepEqual(installed(phone), [g1 + 1, id3]);
    assert.ok(sends(phone));
    // After a reload each still sends on both connections, without a question.
    for (const d of [laptop, phone]) {
      const again = await reload(d);
      assert.ok(sends(again) && sends(again, '#ops', NET2), 'after a reload');
      assert.ok(!said(again, ANY_CHANGED), 'and nothing is announced again');
    }
  }
  // (4) /encrypt scope on one device: the other follows (group I's rule, unchanged).
  const { server, laptop, phone, oldId } = await twoDevicesAnyConn();
  await cmd(laptop, ['scope']);
  assert.deepEqual([...server.slots.keys()], [SLOT]);
  assert.deepEqual(installed(phone), [1, oldId]);
  assert.ok(sends(phone), 'the phone follows the move');
  // ...and a rotation after the move continues too.
  const id5 = await rotate(laptop);
  assert.deepEqual(installed(phone)[1], id5);
  assert.ok(sends(phone));
});

test('FB2-4-2: what continues is only the account\'s own new key; a planted record, a move of another key and a device that was released by a member keep their holds', async () => {
  // A record without `v` in the connection's own slot (the server's key): held.
  {
    const { laptop, phone } = await twoDevicesAnyConn();
    const serverKey = randomKey();
    const planted = await sealRecord(laptop, { k:serverKey, g:5 });
    await deliverKey(phone, SLOT, planted);
    await assertNothingForTheServer(phone, serverKey, 'a record without `v` in the connection\'s slot');
    assert.ok(held(phone));
    assert.ok(said(phone, /The shared key for #ops was changed \(key generation 5\), but this browser cannot confirm that one of your own devices did it\./));
    // Also when it claims `v` of another slot (it does not open for this one).
    const { laptop: l2, phone: p2 } = await twoDevicesAnyConn();
    const other = await l2.run(`_e2ePskSealOwn(${K(SLOT2)}, __ev, 5)`, await keyId(l2, serverKey));
    await deliverKey(p2, SLOT, await sealRecord(l2, { k:serverKey, g:5, v:other }));
    await assertNothingForTheServer(p2, serverKey, 'a `v` of another slot');
  }
  // The old key for all connections, put back by the server in the connection's slot above
  // the account's newer key there, on a device that already has a record of that slot.
  {
    const { laptop, phone, oldKey } = await twoDevicesAnyConn();
    await cmd(laptop, ['rotate']);
    assert.ok(sends(phone));
    const planted = await sealRecord(laptop, { k:oldKey, g:1000 });
    await deliverKey(phone, SLOT, planted);
    await assertNothingForTheServer(phone, oldKey, 'the old key for all connections planted above the newer key');
  }
  // A key moved by /encrypt scope that this device does not vouch for (`v` of kind "moved").
  {
    const server = fakeServer(), master = await masterKey();
    const seed = await browser(server, master);
    server.slots.set(ANY, await sealRecord(seed, { k:randomKey(), g:1 }, ANY));
    server.devices.length = 0;
    const clicker = await browser(server, master);
    await bulkLoad(clicker);
    assert.equal(await sendAnyway(clicker), true);
    const other = await browser(server, master, { store:new Map([[ANCHORS, K({ [ANY]:{ g:1, i:'an-earlier-key' } })]]) });
    await cmd(clicker, ['scope']);
    assert.equal(other.run(`_e2ePskOwnStored(${K(SLOT)})`), 'moved');
    assert.ok(held(other), 'a move is no new key: one device\'s Send anyway, moved, releases no other device');
  }
  // A device whose record of the key for all connections came from a member's message
  // (group H) continues only to a key with the mark.
  {
    const { server, laptop, phone } = await twoDevicesAnyConn();
    phone.store.set(ANCHORS, K({ [ANY]:{ ...JSON.parse(phone.store.get(ANCHORS))[ANY], m:1 } }));
    // A key code of a key without the mark, entered on the laptop.
    await addCode(laptop, await wordsOf(laptop, randomKey()));
    assert.equal(marked(phone), false);
    assert.ok(held(phone), 'no mark: held, as group H\'s rule says');
    // A rotation (marked) continues.
    const { laptop: l2, phone: p2 } = await twoDevicesAnyConn();
    p2.store.set(ANCHORS, K({ [ANY]:{ ...JSON.parse(p2.store.get(ANCHORS))[ANY], m:1 } }));
    await cmd(l2, ['rotate']);
    assert.equal(marked(p2), true);
    assert.ok(sends(p2), 'a marked key continues');
    assert.equal(anchor(p2).m, 1, 'and the new record of the slot keeps "from a member\'s message"');
    void server;
  }
  // A new browser is not released by `v` (unchanged).
  {
    const { server, laptop } = await twoDevicesAnyConn();
    await cmd(laptop, ['rotate']);
    const fresh = await browser(server, laptop.master);
    await bulkLoad(fresh);
    assert.ok(held(fresh));
  }
});

// ── FB2-4-3 ──────────────────────────────────────────────────────────────────────────
test('FB2-4-3: after /encrypt scope, the key for all connections that the server serves again is refused, here, after a reload and on the account\'s other device', async () => {
  const { server, laptop, phone, oldKey } = await twoDevicesAnyConn();
  const oldBlob = server.slots.get(ANY);
  await cmd(laptop, ['scope']);
  assert.ok(said(laptop, /is now tied to this connection/), laptop.notices.join('\n'));
  assert.ok(!sends(laptop, '#ops', NET2), 'the other connection holds (what the user chose)');
  // The server puts the removed record back and serves it.
  server.slots.set(ANY, oldBlob);
  laptop.notices.length = 0;
  await bulkLoad(laptop);
  assert.ok(!sends(laptop, '#ops', NET2), 'the other connection still holds: the removed key does not come back');
  await assertNothingForTheServer(laptop, oldKey, 'the removed key served again', NET2);
  assert.ok(said(laptop, /re-sent an OLDER key for #ops/), laptop.notices.join('\n'));
  assert.ok(sends(laptop), 'the connection the key is tied to goes on');
  const again = await reload(laptop);
  assert.ok(!sends(again, '#ops', NET2), 'also after a reload');
  assert.equal(installed(again, ANY)[0], null);
  // The phone: the server never tells it about the removal (it keeps listing the record),
  // but the account's settings do.
  syncSettings(laptop, phone);
  await bulkLoad(phone);
  assert.ok(!sends(phone, '#ops', NET2), 'the other device holds on the other connection too');
  await assertNothingForTheServer(phone, oldKey, 'the removed key on the other device', NET2);
  const phone2 = await reload(phone);
  assert.equal(installed(phone2, ANY)[0], null, 'and refuses the record after its reload');
  assert.ok(!sends(phone2, '#ops', NET2));
  assert.ok(sends(phone2), 'while the connection the key is tied to goes on');
  // The user's way back is unchanged: the key code on the other connection.
  await addCode(again, await wordsOf(again, oldKey), NET2);
  assert.ok(sends(again, '#ops', NET2));
});

test('FB2-4-3: after /encrypt off, the removed record served again is refused; a new key goes above it; the removed key\'s id still counts for the mark', async () => {
  const { server, laptop, phone } = await twoDevices();
  const blob = server.slots.get(SLOT), id1 = installed(laptop)[1];
  laptop.confirmAnswer = true;
  await cmd(laptop, ['off']);
  assert.ok(!server.slots.has(SLOT));
  assert.equal(settings(laptop).on, 0);
  server.slots.set(SLOT, blob);
  await bulkLoad(laptop);
  assert.equal(installed(laptop)[0], null, 'the removed record is not installed again');
  assert.equal(settings(laptop).on, 0, 'and the chat stays off');
  assert.equal(settings(laptop).ri, id1, 'the removed key\'s id is kept beside the new floor');
  syncSettings(laptop, phone);
  const phone2 = await reload(phone);
  assert.equal(installed(phone2)[0], null, 'nor on the other device once it has the settings');
  // A new key afterwards: one generation above the floor, and both devices use it.
  server.slots.delete(SLOT);
  const id = await rotate(laptop);
  assert.deepEqual(installed(laptop), [3, id]);
  assert.ok(sends(laptop));
  const phone3 = await reload(phone2);
  assert.ok(sends(phone3), 'the other device continues to it');
  // The id kept: the removed key's code entered again gets no mark (as before); a new key
  // code in that chat (on the other connection) does (the floor does not stand for an
  // unrecorded older key).
  const s2 = await twoDevices();
  const removed = await words(s2.laptop);
  await cmd(s2.laptop, ['off']);
  await addCode(s2.laptop, removed);
  assert.equal(marked(s2.laptop), false, 'the removed key gets no mark by its code');
  const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
  await rotate(member, SLOT2);
  await addCode(s2.laptop, await words(member, SLOT2), NET2);
  assert.equal(marked(s2.laptop, SLOT2), true, 'a new key of the new kind does');
});

// ── FB2-4-4 ──────────────────────────────────────────────────────────────────────────
test('FB2-4-4: after this browser\'s clock was hours ahead, a withheld message says why, and /encrypt clock-reset (asked first) ends it', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master, { receipts:true });
  await rotate(d);
  const keyB64 = await d.run(`(async () => bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(SLOT)}]))))()`);
  const bob = await holderOf(keyB64, 'bob');
  const real = Date.now(), AHEAD = 3 * 3600 * 1000;
  const at = (page, t) => page.run('Date.now = (t => () => t)(__ev)', t);
  // The device clock (and a member's, sharing it) is three hours ahead: messages open.
  at(d, real + AHEAD); at(bob, real + AHEAD);
  assert.equal((await receive(d, 'bob', await seal(bob, 'while ahead', 'bob'))).plaintext, 'while ahead');
  // The clock is corrected. A fresh message from a member with a right clock:
  at(d, real); at(bob, real);
  const first = await receive(d, 'bob', await seal(bob, 'now', 'bob'));
  assert.equal(first.status, 'old', 'still withheld: the receipts may have been pruned at the later time');
  // A message that is outside the window by this clock keeps the ordinary text.
  at(bob, real - 2 * 3600 * 1000);
  const reallyOld = (await receive(d, 'bob', await seal(bob, 'really old', 'bob'))).plaintext;
  at(bob, real);
  // The user's choice ends it, after a question that says what it costs.
  d.confirmAnswer = false;
  await cmd(d, ['clock-reset']);
  assert.equal((await receive(d, 'bob', await seal(bob, 'after cancel', 'bob'))).status, 'old', 'Cancel changes nothing');
  d.confirmAnswer = true;
  await cmd(d, ['clock-reset']);
  const wire = await seal(bob, 'after the reset', 'bob');
  assert.equal((await receive(d, 'bob', wire)).plaintext, 'after the reset', 'messages open again after the user\'s reset');
  assert.ok(said(d, /Shared-key messages are checked by this browser's clock again\./), d.notices.join('\n'));
  // What the user was told and asked.
  assert.match(first.plaintext, /^🔐 A shared-key message was withheld: this browser's clock was ahead earlier \(it showed .+\)\. Until the time is within an hour of that, shared-key messages here cannot be checked for repeats\. If this browser's clock is right now, run \/encrypt clock-reset to check them by the current time\./);
  assert.match(reallyOld, /its timestamp is outside the allowed window\. Check the device clocks\./);
  const q = d.asked.filter(a => /^Check shared-key messages by this browser's clock again\?/.test(a));
  assert.equal(q.length, 2, 'asked each time');
  assert.match(q[0], /If you go on, such a message could be shown here again as if it were new\. Go on only if this browser's clock is right now\./);
  // Replay protection is still there for what the receipts hold.
  assert.notEqual((await receive(d, 'bob', wire)).plaintext, 'after the reset', 'shown once only');
  const replay = await d.run(`channelDecryptEx(${K(SLOT)}, __ev, 'bob', { conn_id:${K(NET)}, live:true })`, wire);
  assert.equal(replay?.replay, true, 'the same message again is a repeat');
  // With the clock not ahead there is nothing to reset.
  d.notices.length = 0;
  await cmd(d, ['clock-reset']);
  assert.ok(said(d, /Nothing to reset/), d.notices.join('\n'));
  // A small step back keeps the rule: nothing is reopened by itself.
  at(d, real + 10 * 60 * 1000);
  assert.equal((await receive(d, 'bob', await seal(bob, 'fine', 'bob'))).plaintext, 'fine');
  at(d, real);
  at(bob, real - 55 * 60 * 1000);
  assert.equal((await receive(d, 'bob', await seal(bob, 'just outside by the time reached', 'bob'))).status, 'old');
});

// ── FB2-4-5 ──────────────────────────────────────────────────────────────────────────
test('FB2-4-5: Send anyway still applies when the same key record is loaded again while the question is open; a different key is said', async () => {
  const server = fakeServer(), master = await masterKey();
  const first = await browser(server, master);
  await rotate(first);
  server.devices.length = 0;
  const d = await browser(server, master);
  await bulkLoad(d);
  assert.ok(held(d));
  // The in-app question; a reconnect re-sync reloads every key while it is open.
  d.context.document.body = {};
  d.context.customConfirm = async () => { await bulkLoad(d); return true; };
  assert.equal(await sendAnyway(d), true, 'the answer is applied to the same key, loaded again');
  assert.ok(sends(d));
  // A different key that arrives while the question is open: not applied, and the user is told.
  const { server: s2, laptop, phone } = await twoDevices();
  const fresh = await browser(s2, laptop.master);
  await bulkLoad(fresh);
  fresh.context.document.body = {};
  fresh.context.customConfirm = async () => { await rotate(phone); return true; };
  assert.equal(await sendAnyway(fresh), false);
  assert.ok(said(fresh, /The shared key for #ops changed while you were asked, so Send anyway was not applied\./), fresh.notices.join('\n'));
  assert.ok(held(fresh));
});

// ── FB2-4-6 ──────────────────────────────────────────────────────────────────────────
// The real _showEncryptPanel of app.js on a small stand-in for its document.
function panelOf(d) {
  const cut = name => { const m = new RegExp('^function ' + name + '\\(', 'm').exec(app); assert.ok(m, name); return app.slice(m.index, app.indexOf('\n}\n', m.index) + 2); };
  const el = () => ({ innerHTML:'', textContent:'', classList:{ add() {}, remove() {}, contains: () => false }, dataset:{},
    appendChild() {}, prepend() {}, isConnected:false,
    insertAdjacentHTML(where, html) { this.innerHTML = where === 'afterbegin' ? html + this.innerHTML : this.innerHTML + html; },
    querySelector(sel) { if (!this._q) this._q = {}; return this._q[sel] ||= { textContent:'', prepend() {} }; } });
  const els = { 'encrypt-panel-body':el(), 'encrypt-panel-title':el(), 'encrypt-overlay':el() };
  d.context.document.getElementById = id => els[id] || null;
  d.context.document.createElement = () => el();
  d.run(`var _STATUS_NICK_Q = '\\u0000status'; function _bindEncryptDelegation() {} function isMessagesActive() { return false; }
    function isUploadsActive() { return false; } function isChanListActive() { return false; } function _overlayOpen() {} function closeEncryptPanel() {}
    e2eAppendTroubleshooting = () => {}; function _addEncryptCmdHints() {}
    ${cut('_e2eRealTarget')} ${cut('_e2eUiName')} ${cut('_showEncryptPanel')}`);
  return () => {
    d.run('_showEncryptPanel()');
    const body = els['encrypt-panel-body'];
    return { html: body.innerHTML, detail: body._q?.['.encrypt-status-detail']?.textContent || '' };
  };
}
test('FB2-4-6: the Encryption panel of a channel whose messages are held says so, offers the key and plain text by choice, and not "Make a Key"', async () => {
  // (1) The settings say #ops is encrypted on this connection, but its key is not here.
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master, { state:{ v:1, seq:2, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:1, n:1 } } } });
  const show = panelOf(d);
  assert.equal(sendState(d).mode, 'blocked');
  let p = show();
  assert.doesNotMatch(p.html, /Not encrypted|sent in plaintext|like normal IRC/i, 'not "Not encrypted" for a channel that holds them');
  assert.match(p.html, /Messages Are Held/);
  assert.match(p.detail, /^Encryption is on for #ops but its key is missing on this connection/);
  assert.match(p.html, /data-encrypt-fn="importKey"/);
  assert.match(p.html, /data-encrypt-cmd="off"[\s\S]*Allow Unencrypted Messages Here/);
  assert.doesNotMatch(p.html, /data-encrypt-cmd="keygen"/, 'no second, different key offered');
  // (2) Others write here with a shared key this browser does not have.
  const e = await browser(fakeServer(), master);
  const showE = panelOf(e);
  assert.match(showE().html, /Not encrypted/, 'an ordinary channel: as before');
  const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
  await rotate(member);
  await receive(e, 'bob', await seal(member, 'hello', 'bob'));
  assert.equal(sendState(e).mode, 'blocked');
  p = showE();
  assert.match(p.html, /Messages Are Held/);
  assert.match(p.detail, /^Other people write in #ops with a shared key that this browser does not have/);
  // (3) With the key the panel is as before.
  await rotate(d);
  assert.match(show().html, /<strong>Encrypted<\/strong>/);
});

// ── FB2-4-7 ──────────────────────────────────────────────────────────────────────────
test('FB2-4-7: in a chat whose settings name an earlier key without a key id (turned off under an older release), keys made or rotated here get the mark', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await browser(server, master, { state:{ v:1, seq:3, idfp:'', trust:{}, dm:{}, ch:{ [ANY]:{ on:0, g:1, n:2 } } } });
  await cmd(d, ['keygen']);
  assert.match((await record(d, server.slots.get(SLOT))).m ?? '', /^e2e3\./, 'the generated key\'s record carries the mark');
  assert.equal(marked(d), true);
  await cmd(d, ['rotate']);
  assert.match((await record(d, server.slots.get(SLOT))).m ?? '', /^e2e3\./, 'and the rotated one');
  assert.equal(marked(d), true);
  // A new browser of the account starts by itself when a member writes (group H's release).
  const fresh = await browser(server, master, { state:{ v:1, seq:3, idfp:'', trust:{}, dm:{}, ch:{ [ANY]:{ on:0, g:1, n:2 } } } });
  await bulkLoad(fresh);
  assert.ok(held(fresh));
  const bob = await holderOf(await d.run(`(async () => bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', E2E.channelKeys[${K(SLOT)}]))))()`), 'bob');
  await receive(fresh, 'bob', await seal(bob, 'hi', 'bob'));
  assert.ok(sends(fresh), 'released by a member\'s message');
  // Group H's rule for key codes stands: a code entered in such a chat gets no mark.
  const e = await browser(fakeServer(), master, { state:{ v:1, seq:3, idfp:'', trust:{}, dm:{}, ch:{ [ANY]:{ on:0, g:1, n:2 } } } });
  const member = await browser(fakeServer(), await masterKey(), { nick:'bob' });
  await rotate(member);
  await addCode(e, await words(member));
  assert.equal(marked(e), false, 'a key code may be the unrecorded older key: no mark (group H)');
});

// ── After the independent review: removing a key must not let a key code launder the
//    unrecorded key of a newer generation into a marked record (group H's rule) ──────────
// The account's settings name generation 2 of #ops without a key id (recorded by an old
// release). This browser still holds generation 1. The key code of generation 2's key is
// entered (a) after /encrypt off here, (b) without it. Its record must get no mark, and a new
// browser must stay held after a line written with that key.
for (const offFirst of [true, false]) {
  test(`FB2-4-3 with group H: the key code of an unrecorded newer generation gets no mark ${offFirst ? 'after /encrypt off with an older key installed' : 'while an older key is installed'}`, async () => {
    const server = fakeServer(), master = await masterKey();
    const helper = await browser(fakeServer(), master);
    const K2 = await helper.run(`(async () => (await generateChannelKey()).keyB64)()`);
    server.devices.length = 0;
    const seed = await browser(server, master);
    server.slots.set(SLOT, await sealRecord(seed, { k:randomKey(), g:1 }));
    server.devices.length = 0;
    const d = await browser(server, master);
    await bulkLoad(d);
    d.run(`_e2eMergeStateInto(E2E.state, __ev); _e2eApplyMergedState();`, { v:1, seq:9, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:2, n:50 } } });
    if (offFirst) { d.confirmAnswer = true; await cmd(d, ['off']); }
    assert.equal(d.run(`_e2ePskKnownUnmarked(__ev, null, ${K(SLOT)})`, await keyId(d, K2)), true, 'the unrecorded key still counts as possibly known without a mark');
    await addCode(d, await wordsOf(d, K2));
    const rec = await record(d, server.slots.get(SLOT));
    assert.equal(typeof rec.m, 'undefined', 'the stored record carries no mark');
    assert.equal(marked(d), false);
    const fresh = await browser(server, master);
    await bulkLoad(fresh);
    assert.equal(held(fresh), true);
    await receive(fresh, 'bob', await seal(await holderOf(K2, 'bob'), 'hi', 'bob'));
    assert.equal(sends(fresh), false, 'a new browser is not released by a line written with that key');
  });
}
