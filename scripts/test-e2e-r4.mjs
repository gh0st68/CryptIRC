// R4: long encrypted messages as f1 fragments ("encrypt once, split the ciphertext").
// Offline: the shipped static/e2e.js runs in node vm contexts with disposable WebCrypto
// keys and stubs for the page (no server, browser, network or user data).
// Usage: node scripts/test-e2e-r4.mjs [path/to/e2e.js]
// (with an older e2e.js every check fails: it has no f1 format.)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const LONG = 'The quick brown fox jumps over the lazy dog; ünïcödé ✓ 🔐. ';

function engine(nick = 'alice') {
  const notices = [];
  const store = new Map();
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console, structuredClone, currentUser: 'alice',
    localStorage: { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) },
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => nick, wsend: () => true,
    sysMsg: (...args) => notices.push(args), _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  context.saveSession = async (nick, session) => { context.E2E.dmSessions[nick] = session; };
  context._e2eWriteDeviceSession = async () => {};
  return { run, context, notices };
}

// A sending and a receiving ratchet that share one chain, bound to the same identity AD.
async function ratchetPair(e) {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const dh = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)));
  const ck = b64(rand(32)), identityAD = b64(rand(64));
  e.context.E2E.dmSessions[key('bob')] = { nick: key('bob'), RK: b64(rand(32)), CKs: ck, CKr: null, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: dh, priv: '{}' }, DHr: dh.replace(/^B./, 'BA'), identityAD, skipped: {}, isInitiator: true };
  e.context.E2E.dmSessions[key('alice')] = { nick: key('alice'), RK: b64(rand(32)), CKs: null, CKr: ck, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: dh.replace(/^B./, 'BB'), priv: '{}' }, DHr: dh, identityAD, skipped: {}, isInitiator: false };
}

// Encrypt `text` to bob as the sender does (_e2ePlan + one ratchet step), returning the group.
async function sendDm(e, text, budget) {
  e.context.__t = text;
  const plan = e.run(`_e2ePlan(__t, 'dm', ${budget})`);
  assert.equal(plan.mode, 'f1');
  e.context.__f = { f: [plan.id, plan.n] };
  const env = await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, __t, false, null, __f)`);
  e.context.__env = env;
  return { plan, group: e.run(`_e2eFragJoin('dm', _e2eFragEncodeEnv('dm', __env), __f.f[0], __f.f[1])`) };
}
const openDm = (e, text) => { e.context.__w = text;
  return e.run(`(async () => { const env = e2eDmEnvelopeOf(__w); if (!env) throw new Error('no envelope');
    return _ratchetDecryptInner(${JSON.stringify(key('alice'))}, env); })()`); };
const frags = group => group.split(' ');
const parse = f => { const m = /^(\S+?)~f1\.([A-Za-z0-9_-]{8})\.(\d+)\.(\d+)\.(\S+)$/.exec(f); return { pre: m[1], id: m[2], i: +m[3], n: +m[4], c: m[5] }; };
const build = ({ pre, id, i, n, c }) => `${pre}~f1.${id}.${i}.${n}.${c}`;

test('a long Signal DM is ONE ratchet step, sent as fragments that each fit the line budget', async () => {
  const e = engine();
  await ratchetPair(e);
  const text = LONG.repeat(7);                     // ~ 400 characters
  const budget = e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`);
  const before = { ...e.context.E2E.dmSessions[key('bob')] };
  const { plan, group } = await sendDm(e, text, budget);
  const parts = frags(group);
  assert.equal(parts.length, plan.n);
  assert.ok(plan.n <= 3, `${text.length} characters need few lines (${plan.n})`);
  for (const f of parts) assert.ok(f.length <= budget, `fragment fits (${f.length} <= ${budget})`);
  assert.equal(e.context.E2E.dmSessions[key('bob')].Ns, before.Ns + 1, 'the sender ratchet advanced once');
  // No double base64: the fragments carry base64url of a binary message.
  assert.ok(!group.includes('eyJ'), 'no base64 JSON inside');
  const pt = await openDm(e, group);
  assert.equal(pt, text);
  assert.equal(e.context.E2E.dmSessions[key('alice')].Nr, 1, 'the receiver ratchet advanced once');
  // A replay of the same message is refused (its key is consumed).
  await assert.rejects(openDm(e, group));
});

test('every tamper case fails or stays incomplete, and a forgery never moves the ratchet', async () => {
  const e = engine();
  await ratchetPair(e);
  const text = LONG.repeat(14);
  const { group } = await sendDm(e, text, 300);
  const parts = frags(group).map(parse);
  assert.ok(parts.length >= 3);
  const snapshot = () => JSON.stringify(e.context.E2E.dmSessions[key('alice')]);
  const s0 = snapshot();
  const fails = async (label, text) => {
    e.context.__w = text;
    const g = e.run('e2eFragGroupOf(__w)');
    if (g && (g.bad || !g.complete)) {
      // The browser shows these as an incomplete / invalid message, never in part.
      const shown = e.run('_e2eFragIncomplete(e2eFragGroupOf(__w))');
      assert.match(shown, /Incomplete encrypted message|invalid encrypted message/, label);
      assert.equal(e.run('e2eDmEnvelopeOf(__w)'), null, label);
    } else {
      await assert.rejects(openDm(e, text), label);
    }
    assert.equal(snapshot(), s0, `${label}: the ratchet is untouched`);
  };
  const join = list => list.map(build).join(' ');
  await fails('dropped', join(parts.slice(1)));
  await fails('dropped last', join(parts.slice(0, -1)));
  await fails('reordered', join([parts[1], parts[0], ...parts.slice(2)]));
  await fails('duplicated', join([parts[0], parts[0], ...parts.slice(1)]));
  // Swapped contents (indices kept): the joined ciphertext differs.
  await fails('swapped', join([{ ...parts[1], i: 0 }, { ...parts[0], i: 1 }, ...parts.slice(2)]));
  // Truncated: the first fragments passed off as a shorter message.
  const k = parts.length - 1;
  await fails('count changed', join(parts.slice(0, k).map(p => ({ ...p, n: k }))));
  // Another id on every fragment (the id is in the AD).
  await fails('id changed', join(parts.map(p => ({ ...p, id: 'AAAAAAAA' }))));
  // A foreign fragment (from another message) put in place of one.
  const other = frags((await sendDm(e, LONG.repeat(14), 300)).group).map(parse);
  await fails('foreign fragment', join([parts[0], { ...other[1], id: parts[0].id, n: parts[0].n }, ...parts.slice(2)]));
  await fails('foreign id', join([parts[0], other[1], ...parts.slice(2)]));
  // A flipped character inside a chunk.
  const flip = c => (c[5] === 'A' ? 'B' : 'A');
  await fails('changed byte', join([{ ...parts[0], c: parts[0].c.slice(0, 5) + flip(parts[0].c) + parts[0].c.slice(6) }, ...parts.slice(1)]));
  // An f1 descriptor smuggled into a one-line JSON envelope is not accepted.
  e.context.__w = group;
  const env = e.run('e2eDmEnvelopeOf(__w)');
  assert.equal(e.run(`e2eDmEnvelopeOf('[e2edm2]' + btoa(${JSON.stringify(JSON.stringify(env))}))`), null);
  // The genuine message still opens afterwards.
  assert.equal(await openDm(e, group), text);
});

test('an incomplete message never sticks the ratchet: later ones open, and a late copy still can', async () => {
  const e = engine();
  await ratchetPair(e);
  const m1 = await sendDm(e, 'first ' + LONG.repeat(10), 300);
  const m2 = await sendDm(e, 'second ' + LONG.repeat(10), 300);
  const m3 = await sendDm(e, 'third ' + LONG.repeat(10), 300);
  const partial = frags(m1.group).slice(0, -1).join(' ');
  e.context.__w = partial;
  assert.equal(e.run('e2eDmEnvelopeOf(__w)'), null, 'an incomplete group never opens');
  // Out of order: the third, then the second, arrive first.
  assert.equal(await openDm(e, m3.group), 'third ' + LONG.repeat(10));
  assert.equal(await openDm(e, m2.group), 'second ' + LONG.repeat(10));
  const session = e.context.E2E.dmSessions[key('alice')];
  assert.equal(session.Nr, 3);
  assert.equal(Object.keys(session.skipped).length, 1, 'the missing message keeps one skipped key (bounded)');
  // The first message's fragments arrive late (all of them): it opens with that key, once.
  assert.equal(await openDm(e, m1.group), 'first ' + LONG.repeat(10));
  assert.equal(Object.keys(e.context.E2E.dmSessions[key('alice')].skipped).length, 0);
  await assert.rejects(openDm(e, m1.group), 'a replay is refused');
});

test('e2eDecryptIncoming shows an incomplete or malformed group as one row, never in part', async () => {
  const e = engine();
  await ratchetPair(e);
  const { group } = await sendDm(e, LONG.repeat(14), 300);
  const parts = frags(group);
  e.context.__w = parts.slice(0, 2).join(' ');
  const r = await e.run(`e2eDecryptIncoming('bob', 'alice', __w, { conn_id: ${JSON.stringify(NET)} })`);
  assert.equal(r.encrypted, true);
  assert.match(r.plaintext, new RegExp(`Incomplete encrypted message \\(2 of ${parts.length} parts arrived\\)`));
  e.context.__w = parts[0] + '  ' + parts[1];
  const bad = await e.run(`e2eDecryptIncoming('bob', 'alice', __w, { conn_id: ${JSON.stringify(NET)} })`);
  assert.match(bad.plaintext, /invalid encrypted message/);
  // Shared key in a channel likewise.
  e.context.__w = 'sd8~~f1.AbCdEfGh.0.3.QUJD';
  const psk = await e.run(`e2eDecryptIncoming('bob', '#vault', __w, { conn_id: ${JSON.stringify(NET)} })`);
  assert.match(psk.plaintext, /Incomplete encrypted message \(1 of 3 parts arrived\)/);
  // An incomplete X3DH offer is not shown at all.
  e.context.__w = '[e2ex3dh]~f1.AbCdEfGh.0.3.QUJD';
  const hdr = await e.run(`e2eDecryptIncoming('bob', 'alice', __w, { conn_id: ${JSON.stringify(NET)} })`);
  assert.equal(hdr.plaintext, null);
});

async function pskEngine() {
  const e = engine();
  const aes = await webcrypto.subtle.importKey('raw', rand(32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  e.context.__aes = aes;
  e.run(`E2E.channelKeys = { '#vault': __aes }; E2E._chanKeyGen = { '#vault': 1 }; _e2ePskIds.set(__aes, 'kid1');`);
  e.context._e2ePskNetworkName = () => 'testnet';
  e.context._e2ePskKeyCurrent = () => true;
  e.context._e2ePskAdmitLive = async () => 'accepted';
  const enc = (text, piece) => { e.context.__t = text; e.context.__s = piece;
    return e.run(`channelEncrypt('#vault', __t, 'bob', false, ${JSON.stringify(NET)}, __s)`); };
  const dec = wire => { e.context.__w = wire;
    return e.run(`channelDecryptEx('#vault', __w, 'bob', { conn_id: ${JSON.stringify(NET)}, recipient: '#vault' })`); };
  return { e, enc, dec };
}

test('a long shared-key message is one AES-GCM, sent as fragments; id and count are bound', async () => {
  const { e, enc, dec } = await pskEngine();
  const text = LONG.repeat(20);
  e.context.__t = text;
  const plan = e.run(`_e2ePlan(__t, 'psk', 300)`);
  assert.equal(plan.mode, 'f1');
  const group = await enc(text, { f: [plan.id, plan.n] });
  const parts = frags(group).map(parse);
  assert.equal(parts.length, plan.n);
  for (const f of frags(group)) assert.ok(f.length <= 300);
  const ok = await dec(group);
  assert.equal(ok.pt, text);
  assert.equal(ok.verified, true);
  const join = list => list.map(build).join(' ');
  const k = parts.length - 1;
  for (const [label, forged] of [
    ['count changed', join(parts.slice(0, k).map(p => ({ ...p, n: k })))],
    ['id changed', join(parts.map(p => ({ ...p, id: 'BBBBBBBB' })))],
    ['swapped', join([{ ...parts[1], i: 0 }, { ...parts[0], i: 1 }, ...parts.slice(2)])],
  ]) assert.equal((await dec(forged))?.pt, undefined, label);
  assert.equal(await dec(join(parts.slice(1))), null, 'incomplete: nothing to open');
  // A v4 envelope only exists as fragments.
  e.context.__w = group;
  const env = e.run(`_e2eFragEnvelope(e2eFragGroupOf(__w), 'psk')`);
  assert.equal(env.v, 4);
  assert.equal((await dec('sd8~' + btoa(JSON.stringify(env))))?.pt, undefined);
  // One-line messages keep the v2 wire; v2 and v3 still open.
  const one = await enc('one line', null);
  assert.equal(JSON.parse(atob(one.slice(4))).v, 2);
  assert.equal((await dec(one)).pt, 'one line');
  const v3 = await enc('a v3 piece from 0.5.48 ', ['AAAAAAAAAAAA', 0, 2]);
  assert.equal((await dec(v3)).pt, 'a v3 piece from 0.5.48 ');
});

test('older formats are still read: v2 one-line and v3 pieces (Signal)', async () => {
  const e = engine();
  await ratchetPair(e);
  const v2 = '[e2edm2]' + btoa(JSON.stringify(await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, 'short', false, null, null)`)));
  e.context.__s = ['AAAAAAAAAAAA', 0, 2];
  const v3 = '[e2edm2]' + btoa(JSON.stringify(await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, 'piece one ', false, null, __s)`)));
  assert.equal(await openDm(e, v2), 'short');
  assert.equal(await openDm(e, v3), 'piece one ');
  assert.deepEqual({ ...e.run(`e2ePieceOf(${JSON.stringify(v3)})`) }, { id: 'AAAAAAAAAAAA', i: 0, n: 2 });
  // A message that fits one line still goes out as v2 (CryptIRC 0.5.48 and older read it).
  assert.equal(e.run(`_e2ePlan('short', 'dm', 330).mode`), 'v2');
  assert.equal(e.run(`_e2ePlan('short', 'psk', 330).mode`), 'v2');
});

test('the X3DH/PQXDH offer of a first message goes as f1 too, and decodes to the same object', async () => {
  const e = engine();
  const hdr = {
    sender_ik: b64(rand(65)), sender_sign_ik: b64(rand(65)), ephemeral_pub: b64(rand(65)), used_otpk_id: 17, spk_id: 3,
    pq_key_id: 2, pq_ct: b64(rand(1088)), sender_sign_sig: b64(rand(71)), offer_time: 1765000000, note: 'not base64 at all!',
    nested: { a: [1, 2] }, nothing: null,
  };
  e.context.__h = hdr;
  const lines = e.run(`_e2eHeaderLines(__h, 'bob', ${JSON.stringify(NET)}, 'f1')`);
  assert.equal(lines.length, 1, 'one group (the server cuts and paces it)');
  const budget = e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`);
  const parts = lines[0].split(' ');
  for (const f of parts) assert.ok(f.length <= budget);
  const legacy = e.run(`_e2eHeaderLines(__h, 'bob', ${JSON.stringify(NET)})`);
  assert.ok(parts.length < legacy.length, `f1 offer: ${parts.length} lines, legacy: ${legacy.length}`);
  e.context.__w = lines[0];
  const back = e.run(`_e2eFragEnvelope(e2eFragGroupOf(__w), 'hdr')`);
  assert.equal(JSON.stringify(back), JSON.stringify(hdr), 'same keys, order and values');
  // Through the receive path: handed to the offer handler like a legacy offer.
  const seen = [];
  e.context.E2E.identityKeys = {};
  e.context._e2eHandleHeader = async (from, h, via) => { seen.push([from, JSON.stringify(h), via]); };
  const r = await e.run(`e2eDecryptIncoming('bob', 'alice', __w, { conn_id: ${JSON.stringify(NET)} })`);
  assert.equal(r.plaintext, null, 'an offer is never shown');
  assert.deepEqual(seen, [['bob', JSON.stringify(hdr), 'irc']]);
  // A real PQXDH-sized offer with the shipped codec stays far under the 32-line legacy limit.
  assert.ok(parts.length <= 7, `${parts.length}`);
});

test('line budget: the learned user@host is used (with a 10-byte margin), the worst case until then', () => {
  const e = engine('n'.repeat(9));
  const unknown = e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`);
  assert.equal(unknown, 512 - 153 - 9 - 3);
  e.run(`e2eNoteSelfUserhost(${JSON.stringify(NET)}, 30)`);
  const known = e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`);
  assert.equal(known, 510 - (1 + 9 + 1 + 30 + 10 + 1 + 7 + 1 + 3 + 2));
  assert.equal(known - unknown, 128 - 30, 'the room the worst case reserved is used');
  // The line that results fits what every recipient receives.
  assert.ok(1 + 9 + 1 + 30 + ' PRIVMSG '.length + 3 + 2 + known + 2 <= 512 - 10 + 2);
  e.run(`e2eNoteSelfUserhost(${JSON.stringify(NET)}, 0)`);
  assert.equal(e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`), unknown, 'reset (reconnect) → worst case');
  e.run(`e2eNoteSelfUserhost(${JSON.stringify(NET)}, 999)`);
  assert.equal(e.run(`_e2eWireBudget('bob', ${JSON.stringify(NET)})`), unknown, 'an implausible length is ignored');
});

test('bounds: at most 64 fragments; longer text is refused with the paste hint', () => {
  const e = engine();
  e.context.__t = 'x'.repeat(40000);
  assert.throws(() => e.run(`_e2ePlan(__t, 'dm', 300)`), /too long/);
  e.context.__t = 'x'.repeat(9000);
  const plan = e.run(`_e2ePlan(__t, 'dm', 300)`);
  assert.ok(plan.n <= 64);
  // The parser refuses more than 64 fragments, oversized groups and junk.
  assert.equal(e.run(`e2eFragGroupOf('[e2edm2]~f1.AbCdEfGh.0.65.QUJD').bad`), true);
  e.context.__w = Array.from({ length: 70 }, (_, i) => `[e2edm2]~f1.AbCdEfGh.${i}.64.${'Q'.repeat(480)}`).join(' ');
  assert.equal(e.run('e2eFragGroupOf(__w).bad'), true);
  assert.equal(e.run(`e2eFragGroupOf('[e2edm2]eyJoIjp7fX0=')`), null, 'v2 is not f1');
});

test('history: an f1 wire is cached and asked for by its digest (fits a history-sync request)', async () => {
  const e = engine();
  const group = `[e2edm2]~f1.AbCdEfGh.0.2.${'Q'.repeat(400)} [e2edm2]~f1.AbCdEfGh.1.2.${'R'.repeat(400)}`;
  e.context.__w = group;
  const k = await e.run('_e2eHistoryWireKey(__w)');
  assert.match(k, /^f1#[0-9a-f]{64}$/);
  assert.equal(await e.run(`_e2eHistoryWireKey(${JSON.stringify(k)})`), k, 'a key is its own key');
  assert.equal(await e.run(`_e2eHistoryWireKey('[e2edm2]eyJ9')`), '[e2edm2]eyJ9', 'one-line wires are unchanged');
});
