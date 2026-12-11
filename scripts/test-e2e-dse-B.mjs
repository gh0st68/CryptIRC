// DSE group B: shared-key channel keys (generations, concurrent rotation, replay-receipt
// quotas, NETWORK-name collisions) and the clear-text guard for TOPIC / KICK / PART /
// QUIT / AWAY. No servers and no browser: static/e2e.js runs in a node vm with a fake
// account server (channel-key slots with the same compare-and-swap as src/e2e.rs) and an
// in-memory IndexedDB. Usage: node scripts/test-e2e-dse-B.mjs [path/to/e2e.js]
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
async function settle(n = 40) { for (let i = 0; i < n; i++) await tick(); }

// ── The account server's channel-key slots (src/main.rs E2EStoreChannelKey) ─────────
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
      }
    },
  };
}

// `upgraded`: the page knows the account's storage as being in the final format (what
// _e2eBoot sets on every current account), so the records it stores say that a device of
// this account stored them (FBL group I: `v`), which is what lets another device continue
// to a rotated key without a hold.
async function device(server, master, { state = null, upgraded = false } = {}) {
  const store = new Map();
  const notices = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto,
    currentUser: 'alice', setTimeout, clearTimeout,
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: '#ops' },
    networks: [],
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => 'alice',
    sysMsg: (...args) => notices.push(args.join(' | ')),
  });
  context.window = context;
  const self = { context, notices };
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(engine);
  context.__master = master;
  context.__state = state || { v:1, seq:1, idfp:'', trust:{}, dm:{}, ch:{} };
  self.run('E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready";');
  if (upgraded) self.run('E2E._migrated = true; E2E._fullyUpgraded = true;');
  server.devices.push(self);
  return self;
}
const masterKey = () => webcrypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
async function rotate(d, slot = SLOT) {
  return d.run(`(async () => { const { keyB64, key } = await generateChannelKey();
    await storeChannelKey(${JSON.stringify(slot)}, key, keyB64); return _e2ePskIds.get(key); })()`);
}
const installed = (d, slot = SLOT) => JSON.parse(d.run(`JSON.stringify([E2E._chanKeyGen[${JSON.stringify(slot)}] ?? null, _e2ePskIds.get(E2E.channelKeys[${JSON.stringify(slot)}]) ?? null])`));
async function decodeSlot(d, blob, slot = SLOT) {
  return d.run(`(async () => { const r = await _e2eDecodeChanBlob(__ev, ${JSON.stringify(slot)});
    const id = bytesToBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', r.raw))); r.raw.fill(0); return JSON.stringify([r.g, id]); })()`, blob).then(JSON.parse);
}

// ── DSE-4-3 ──────────────────────────────────────────────────────────────────────────
test('DSE-4-3: two devices rotating at once get successive generations, both end on the winner', async () => {
  const server = fakeServer(), master = await masterKey();
  const laptop = await device(server, master, { upgraded:true }), phone = await device(server, master, { upgraded:true });
  await rotate(laptop);
  await settle();
  assert.deepEqual(installed(phone), installed(laptop), 'both start on the same key');
  const [a, b] = await Promise.all([rotate(laptop), rotate(phone)]);
  await settle();
  const [g, id] = await decodeSlot(laptop, server.slots.get(SLOT));
  assert.equal(g, 3, 'the second rotation went on top of the first (generation 3), not beside it');
  assert.ok(id === a || id === b);
  assert.deepEqual(installed(laptop), [3, id]);
  assert.deepEqual(installed(phone), [3, id], 'no device is left on a key the channel no longer uses');
  const loser = id === a ? phone : laptop;
  assert.ok(loser.notices.some(n => /changed on another of your devices/.test(n)), 'the replaced rotation is announced');
});

// ── DSE-4-2 ──────────────────────────────────────────────────────────────────────────
test('DSE-4-2: a different key for an already recorded generation is refused with a warning', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await device(server, master);
  const keep = await rotate(d);
  await settle();
  // A blob for the same generation with another key (sealed by the account, e.g. a
  // concurrent rotation by an old client, served by the server instead of ours).
  const forged = await d.run(`(async () => { const { keyB64 } = await generateChannelKey();
    return aesEncryptBlob(new TextEncoder().encode(JSON.stringify({ k:keyB64, g:1 })), _e2eCtxChan(${JSON.stringify(SLOT)})); })()`);
  await d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:SLOT, blob:forged });
  assert.deepEqual(installed(d), [1, keep]);
  assert.ok(d.notices.some(n => /different key .* same key generation/.test(n)));
});

test('DSE-4-2: the key id is kept in the authenticated settings and survives merges', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await device(server, master);
  const id = await rotate(d);
  await settle();
  assert.deepEqual(JSON.parse(d.run(`JSON.stringify(E2E.state.ch[${JSON.stringify(SLOT)}])`)).i, id);
  // A fresh device whose settings name generation 1 with this id refuses another gen-1 key.
  const fresh = await device(fakeServer(), master, { state: { v:1, seq:9, idfp:'', trust:{}, dm:{}, ch:{ [SLOT]:{ on:1, g:1, n:1, i:'someone-else' } } } });
  await fresh.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:SLOT, blob:server.slots.get(SLOT) });
  assert.equal(installed(fresh)[1], null, 'not installed: settings recorded another key for generation 1');
  // Merge: the id travels with the highest generation.
  const merged = d.run(`(() => { const dst = { ch:{ a:{ on:1, g:2, n:5, i:'two' } } };
    _e2eMergeStateInto(dst, { ch:{ a:{ on:1, g:3, n:1, i:'three' } } }); const x = dst.ch.a;
    const dst2 = { ch:{ a:{ on:1, g:3, n:1, i:'three' } } };
    _e2eMergeStateInto(dst2, { ch:{ a:{ on:0, g:2, n:9, i:'two' } } });
    return JSON.stringify([x, dst2.ch.a]); })()`);
  const [x, y] = JSON.parse(merged);
  assert.equal(x.g, 3); assert.equal(x.i, 'three');
  assert.equal(y.g, 3); assert.equal(y.i, 'three', 'a newer "off" entry keeps the id of generation 3'); assert.equal(y.on, 0);
});

test('DSE-4-2: the continuity checkpoint refuses settings that roll a channel generation back', async () => {
  const d = await device(fakeServer(), await masterKey());
  const cp = st => d.run('_e2eStateCheckpoint(__ev)', st);
  const old = cp({ idfp:'f', idfpGeneration:1, seq:10, ch:{ '#ops':{ on:1, g:6 }, '#x':{ on:0, g:2 } } });
  const follows = next => d.run('_e2eStateFollows(__ev[0], __ev[1])', [old, next]);
  assert.equal(follows(cp({ idfp:'f', idfpGeneration:1, seq:11, ch:{ '#ops':{ on:1, g:6 }, '#x':{ on:0, g:2 } } })), true);
  assert.equal(follows(cp({ idfp:'f', idfpGeneration:1, seq:12, ch:{ '#ops':{ on:1, g:7 }, '#x':{ on:0, g:2 }, '#new':{ on:1, g:1 } } })), true);
  assert.equal(follows(cp({ idfp:'f', idfpGeneration:1, seq:12, ch:{ '#ops':{ on:1, g:5 }, '#x':{ on:0, g:2 } } })), false,
    'a larger seq with the pre-rotation generation is a rollback');
  assert.equal(follows(cp({ idfp:'f', idfpGeneration:1, seq:12, ch:{ '#ops':{ on:1, g:6 } } })), false, 'a dropped channel is a rollback');
  // Checkpoints saved by earlier versions (no channel list) still accept.
  assert.equal(d.run('_e2eStateFollows(__ev[0], __ev[1])', [{ idfp:'f', generation:1, seq:10 }, cp({ idfp:'f', idfpGeneration:1, seq:10, ch:{} })]), true);
});

test('DSE-4-2: a newer key replacing the one in use is announced, also on a reconnect load', async () => {
  const server = fakeServer(), master = await masterKey();
  const d = await device(server, master, { upgraded:true }), other = await device(fakeServer(), master, { upgraded:true });
  await rotate(d);
  await settle();
  // Another device's later rotation (generation 2) arrives as part of a bulk reload. (Its
  // record says that a device of this account stored it, as storeChannelKey writes it.)
  const blob = await other.run(`(async () => { const { keyB64 } = await generateChannelKey();
    const v = await _e2ePskSealOwn(${JSON.stringify(SLOT)}, await _e2eRawKeyId(base64ToBytes(keyB64)), 2);
    return aesEncryptBlob(new TextEncoder().encode(JSON.stringify({ k:keyB64, g:2, v })), _e2eCtxChan(${JSON.stringify(SLOT)})); })()`);
  d.run(`E2E._bulkKeyLoad = new Set([${JSON.stringify(SLOT)}])`);
  d.notices.length = 0;
  await d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:SLOT, blob });
  assert.equal(installed(d)[0], 2);
  assert.ok(d.notices.some(n => /changed on another of your devices or tabs \(key generation 2\)\. Messages now use the new key\./.test(n)));
  // The same key coming back is silent.
  d.notices.length = 0;
  d.run(`E2E._bulkKeyLoad = new Set([${JSON.stringify(SLOT)}])`);
  await d.run('e2eHandleEvent(__ev)', { type:'e2e_channel_key', channel:SLOT, blob });
  assert.deepEqual(d.notices, []);
});

// ── DSE-4-4 ──────────────────────────────────────────────────────────────────────────
// A small in-memory IndexedDB object store (IDB key order: number < string < array).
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
  return { op, size: prefix => data.filter(([k]) => Array.isArray(k) && k[0] === prefix).length };
}
async function admissionFixture(caps) {
  const d = await device(fakeServer(), await masterKey());
  const idb = fakeIdb();
  d.context.__idb = idb.op;
  d.context.IDBKeyRange = { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) };
  d.run(`_e2eIdbOp = (mode, fn) => __idb(mode, fn); ${caps}`);
  const admit = (id, ts, account, key, scope) => d.run(`(async () => _e2ePskAdmitLive(__ev[0], __ev[1], () => true,
    await _e2ePskQuotas(__ev[2], __ev[3], __ev[4])))()`, [id, ts, account, key, scope]);
  return { d, idb, admit };
}

test('DSE-4-4: one key holder filling replay receipts withholds only their own conversation', async () => {
  const f = await admissionFixture('');
  assert.deepEqual(JSON.parse(f.d.run('JSON.stringify([E2E_PSK_SCOPE_CAP, E2E_PSK_KEY_CAP, E2E_PSK_LIVE_CAP])')), [8192, 16384, 65536]);
  assert.equal((await f.d.run('_e2ePskQuotas("alice","K1","s")')).length, 2, 'every admission names its scope and key quotas');
  // Tiny caps (3 per sender scope, 5 per key) through the same admission code.
  f.d.run(`_e2ePskQuotas = async (a, k, s) => [[await _e2eSha256Hex(JSON.stringify(['s',a,k,s])), 3], [await _e2eSha256Hex(JSON.stringify(['k',a,k])), 5]]`);
  const now = Math.floor(Date.now() / 1000);
  const mallory = '["net","channel","#ops","mallory"]', bob = '["net","channel","#ops","bob"]', dm = '["net","dm","carol","alice"]';
  for (let i = 0; i < 3; i++) assert.equal(await f.admit('m' + i, now, 'alice', 'K1', mallory), 'accepted');
  assert.equal(await f.admit('m3', now, 'alice', 'K1', mallory), 'full', 'the flooder hits their own quota');
  assert.equal(await f.admit('b0', now, 'alice', 'K1', bob), 'accepted', 'another sender in the same chat still gets through');
  assert.equal(await f.admit('b0', now, 'alice', 'K1', bob), 'duplicate', 'replays are still refused');
  assert.equal(await f.admit('m4', now, 'alice', 'K1', '["net","channel","#ops","mallory2"]'), 'accepted');
  assert.equal(await f.admit('m5', now, 'alice', 'K1', '["net","channel","#ops","mallory3"]'), 'full', 'the whole chat is bounded per key');
  assert.equal(await f.admit('c0', now, 'alice', 'K2', dm), 'accepted', 'other shared-key chats are unaffected');
  assert.equal(await f.admit('c1', now, 'bob-account', 'K1', bob), 'accepted', 'other accounts on this origin are unaffected');
  // Expired receipts leave together with their quota entries.
  assert.equal(await f.admit('x0', now - 3500, 'alice', 'K3', dm), 'accepted');
  const receipts = f.idb.size('psk-live:v1'), quota = f.idb.size('psk-quota:v1');
  f.d.run('__realNow = Date.now; Date.now = () => __realNow() + 200000;');
  try { assert.equal(await f.admit('x1', now, 'alice', 'K4', dm), 'accepted'); }
  finally { f.d.run('Date.now = __realNow;'); }
  assert.equal(f.idb.size('psk-live:v1'), receipts, 'one receipt expired, one added');
  assert.equal(f.idb.size('psk-quota:v1'), quota, 'its two quota entries left with it');
});

// ── DSE-4-5 ──────────────────────────────────────────────────────────────────────────
test('DSE-4-5: the same network-bound key on two connections with one NETWORK name is pointed out once', async () => {
  const d = await device(fakeServer(), await masterKey());
  d.context.networks.push({ config:{ id:NET, server:'irc.home.net', port:6697, label:'Home' }, network_name:'HomeNet' },
                         { config:{ id:NET2, server:'irc.lookalike.example', port:6697, label:'Other' }, network_name:'HomeNet' });
  await d.run(`(async () => { const { keyB64, key } = await importChannelKeyFromWords((await generateChannelKey()).keyWords);
    E2E.channelKeys[${JSON.stringify(SLOT)}] = key; await _e2eRecordPskKey(key, base64ToBytes(keyB64));
    const again = (await importChannelKeyFromWords(bytesToMnemonic(base64ToBytes(keyB64)).join(' '))).key;
    E2E.channelKeys['@${NET2}:#ops'] = again; await _e2eRecordPskKey(again, base64ToBytes(keyB64)); })()`);
  d.run(`E2E._chanKeyGen[${JSON.stringify(SLOT)}] = 1`);
  // Round 2 (DSE-4-2): a key installed without this device vouching for it is held for
  // sending; this test is about the collision warning, so the key counts as confirmed.
  d.run(`_e2ePskSetAnchor(${JSON.stringify(SLOT)}, 1, _e2ePskIds.get(E2E.channelKeys[${JSON.stringify(SLOT)}]))`);
  assert.equal(d.run(`e2eTargetState('#ops', { conn_id:'${NET}' }).mode`), 'psk');
  d.run(`e2eTargetState('#ops', { conn_id:'${NET}' })`);
  const warned = d.notices.filter(n => /also used on Other \(irc\.lookalike\.example:6697\), which calls itself the same IRC network/.test(n));
  assert.equal(warned.length, 1);
  // A different advertised name: no warning.
  d.context.networks[1].network_name = 'ElseNet';
  d.notices.length = 0;
  d.run(`_e2ePskCollisionsWarned.clear(); e2eTargetState('#ops', { conn_id:'${NET}' })`);
  assert.deepEqual(d.notices, []);
});

// ── DSE-7-1 ──────────────────────────────────────────────────────────────────────────
test('DSE-7-1: e2eChannelProtected reports shared-key channels only', async () => {
  const d = await device(fakeServer(), await masterKey());
  await rotate(d);
  await settle();
  assert.equal(d.run(`e2eChannelProtected('#ops', '${NET}')`), true);
  assert.equal(d.run(`e2eChannelProtected('#OPS', '${NET}')`), true);
  assert.equal(d.run(`e2eChannelProtected('#open', '${NET}')`), false);
  assert.equal(d.run(`e2eChannelProtected('bob', '${NET}')`), false);
});

test('DSE-7-1: the browser asks before a topic / away / quit text goes in clear, and drops kick reasons', () => {
  const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
  const cmd = name => { const at = app.indexOf(`case '${name}'`); assert.ok(at > 0, name); return app.slice(at, app.indexOf("\n      case '", at + 10)); };
  assert.match(cmd('TOPIC'), /_clearTextConfirm\(conn_id,\[target\],'topic'/);
  assert.match(cmd('TOPIC'), /e2e_clear_ok:true/);
  // R2-B: /away asks one question through _awayConfirm (the shared-key channel, the private
  // chats, or both named together); the channel part is the same check as before.
  assert.match(cmd('AWAY'), /await _awayConfirm\(conn_id\)/);
  const away = app.slice(app.indexOf('async function _awayConfirm('), app.indexOf('\n}\n', app.indexOf('async function _awayConfirm(')));
  assert.match(away, /_clearTextProtected\(conn_id,_joinedChannelNames\(conn_id\)\)/);
  assert.match(away, /_clearTextConfirm\(conn_id,\[hit\],'away message'/);
  assert.match(cmd('QUIT'), /_clearTextConfirm\(conn_id,_joinedChannelNames\(conn_id\),'quit message'/);
  assert.match(cmd('QUIT'), /reason_clear_ok:true/);
  assert.match(cmd('KICK'), /_kickRaw\(conn_id,target,/);
  assert.doesNotMatch(app, /raw:`KICK \$\{target\} [^`]*:\$\{/, 'every KICK frame goes through _kickRaw');
  const edit = app.slice(app.indexOf('async function editTopic('), app.indexOf('function _clearTextProtected('));
  assert.match(edit, /_clearTextConfirm\(conn_id,\[target\],'topic'/);
  assert.match(app, /function _kickRaw\(conn_id,target,nick,reason\)\{\n  return _clearTextProtected\(conn_id,\[target\]\)\?`KICK \$\{target\} \$\{nick\}`/);
});
