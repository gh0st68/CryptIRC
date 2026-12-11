// R4FX-E: review fixes for the long-message code (REVIEW-R4-A 5/6, REVIEW-R4-C M5).
// - f1 wire is canonical: one text per message (re-cut / re-padded / bit-flipped / padded
//   varint copies are malformed), the same rule as the server's joiner.
// - an offer field `undefined` does not make the f1 offer undecodable; a cutting error spends
//   no Signal ratchet step.
// - M5: per contact and per shared-key conversation, this device learns from AUTHENTICATED,
//   fresh messages whether the people there read f1; to someone known to run CryptIRC 0.5.48
//   or older a long message goes as v3 pieces (readable by 0.5.48 — checked with the real
//   0.5.48 engine), with the offer in the legacy form; forged, replayed or own lines never
//   teach "older", and new evidence wins.
// Offline: static/e2e.js in node vm contexts with disposable WebCrypto keys, an in-memory
// IndexedDB and page stubs (no server, browser, network or user data). The 0.5.48 engine
// comes from OLD_E2E_JS=<file> or `git show 6e25749:static/e2e.js` (those checks are skipped
// when neither is available).
// Usage: node scripts/test-e2e-r4fx-E.mjs   (E2E_JS=<file> runs it against another copy)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
let OLD = null;
try {
  OLD = process.env.OLD_E2E_JS ? readFileSync(process.env.OLD_E2E_JS, 'utf8') :
    execFileSync('git', ['show', '6e25749:static/e2e.js'], { cwd: new URL('..', import.meta.url), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 << 20 });
} catch (_) { OLD = null; }
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const LONG = 'The quick brown fox jumps over the lazy dog; ünïcödé ✓ 🔐. ';
const settle = () => new Promise(r => setTimeout(r, 30));

// ── A small in-memory IndexedDB object store (IDB key order: number < string < array) ──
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
      transaction: { abort() { aborted = true; data = snapshot; reject(Object.assign(new Error('aborted'), { intentional: true })); }, commit() {} },
      get: k => request(() => { const i = find(k); return i < 0 ? undefined : data[i][1]; }),
      getKey: k => request(() => find(k) < 0 ? undefined : k),
      getAll: r => request(() => data.filter(([k]) => inRange(k, r)).map(([, v]) => v)),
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
  return { op };
}

// One device: `nick` on NET, account `user`, with an in-memory IndexedDB.
function engine(nick, { src = ENGINE, user = nick } = {}) {
  const notices = [], sends = [];
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, structuredClone, currentUser: user,
    console: { log: () => {}, info: () => {}, warn: () => {}, error: () => {} },   // expected refusals are logged
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    setTimeout, clearTimeout, getNick: () => nick, wsend: m => { sends.push(m); return true; }, rateLimitedSend: m => sends.push(m),
    sysMsg: (cid, target, text) => notices.push({ target, text }), _isServiceNick: () => false, _dmTarget: n => n,
    updateE2EIndicator: () => {}, networks: [{ config: { id: NET }, network_name: 'testnet' }],
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(src);
  context.__idb = fakeIdb().op;
  context.IDBKeyRange = { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) };
  run(`_e2eIdbOp = (mode, fn) => __idb(mode, fn);
    E2E.keyReady = true; E2E.identityReady = true; E2E.identityKeys = {}; E2E._bootPhase = 'ready';
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };
    _e2eSessFp = async () => 'fp'; _e2eSessPinMismatch = () => false; e2eRememberDmHistory = async () => {};
    _e2eWs = async () => true; _e2eRefreshOfferTime = async () => {}; updateE2EIndicator = () => {};
    // The send path around the format decision (target state and readiness) is stubbed.
    _e2eTargetGated = () => false; _e2eReadyToSendInner = async () => true; _e2eLegacyPendingStart = () => false;`);
  context.saveSession = async (n, session) => { context.E2E.dmSessions[n] = session; };
  return { run, context, notices, sends, nick };
}
// A Signal session between devices `a` and `b` (both directions), bound to one identity AD.
async function signalPair(a, b) {
  const pub = async () => { const p = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    return b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', p.publicKey))); };
  const dhA = await pub(), dhB = await pub(), ab = b64(rand(32)), ba = b64(rand(32)), identityAD = b64(rand(64));
  const session = (dhs, dhr, cks, ckr) => ({ RK: b64(rand(32)), CKs: cks, CKr: ckr, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: dhs, priv: '{}' }, DHr: dhr, identityAD, skipped: {}, isInitiator: true });
  a.context.E2E.dmSessions[key(b.nick)] = { nick: key(b.nick), ...session(dhA, dhB, ab, ba) };
  b.context.E2E.dmSessions[key(a.nick)] = { nick: key(a.nick), ...session(dhB, dhA, ba, ab) };
  for (const [x, y] of [[a, b], [b, a]]) {
    x.run(`E2E.state.dm[${K(key(y.nick))}] = { on: 1, n: 1 }; E2E.trustStore[${K(key(y.nick))}] = { fingerprint: 'a'.repeat(64) };`);
  }
}
// What the device sends for a typed message to `target`: the first wire plus the pieces
// handed back to the caller (`defer`), as the composer queues them.
async function typed(d, target, text, mode = 'dm') {
  d.context.__text = text; d.context.__tails = [];
  d.run(`e2eTargetState = () => ({ mode: ${K(mode)} })`);
  const first = await d.run(`e2eEncryptOutgoing(${K(target)}, __text, ${K(NET)}, { defer: __tails })`);
  await settle();
  if (typeof first !== 'string') return { blocked: d.run('E2E.lastBlockReason'), wires: [] };
  return { wires: [first, ...d.context.__tails.map(t => t.raw.slice(t.raw.indexOf(' :') + 2))] };
}
// `d` receives `wire` from `from` (live): the plaintext shown.
async function receive(d, from, wire, target = d.nick) {
  d.context.__w = wire;
  const r = await d.run(`e2eDecryptIncoming(${K(from)}, ${K(target)}, __w, { conn_id: ${K(NET)}, live: true })`);
  await settle();
  return r;
}
const fmtOf = (d, mode, conv) => d.run(`_e2eFmtOf(${K(mode)}, ${K(NET)}, ${K(conv)})`);
const v3Of = wire => { const env = JSON.parse(atob(wire.slice(wire.startsWith('sd8~') ? 4 : 8))); return env.s; };
const joinPieces = texts => texts.join('').replaceAll('⁣', '');

// ── REVIEW R4-A 5: canonical f1 ────────────────────────────────────────────────────────
test('R4-A 5: an f1 group is accepted only in its canonical form (cut, base64url, varints)', async () => {
  const d = engine('alice');
  const aes = await webcrypto.subtle.importKey('raw', rand(32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  d.context.__aes = aes;
  d.run(`E2E.channelKeys = { '#vault': __aes }; E2E._chanKeyGen = { '#vault': 1 }; _e2ePskIds.set(__aes, 'kid1');`);
  d.context.__t = LONG.repeat(12);
  const plan = d.run(`_e2ePlan(__t, 'psk', 300)`);
  const group = await d.run(`channelEncrypt('#vault', __t, 'bob', false, ${K(NET)}, { f: [${K(plan.id)}, ${plan.n}] })`);
  const ok = g => { d.context.__g = g; const x = d.run('e2eFragGroupOf(__g)'); return !!x && !x.bad && x.complete && !!d.run(`_e2eFragEnvelope(e2eFragGroupOf(__g), 'psk')`); };
  assert.equal(ok(group), true, 'the sender\'s own group');
  const parts = group.split(' ').map(f => { const m = /^(.*\.)(\S+)$/.exec(f); return [m[1], m[2]]; });
  assert.ok(parts.length >= 3);
  // Re-cut: one character moved from fragment 0 to fragment 1 (same id/count, same bytes).
  const recut = parts.map(([h, c], i) => i === 0 ? h + c.slice(0, -1) : i === 1 ? h + parts[0][1].slice(-1) + c : h + c).join(' ');
  assert.equal(ok(recut), false, 're-cut chunks are refused');
  // The last character's unused bits flipped (the same bytes decode; another text).
  const last = parts.length - 1, tail = parts[last][1];
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const idx = alphabet.indexOf(tail.at(-1));
  const bits = (d.run('_e2eB64u(e2eFragGroupOf(__g).bytes)', d.context.__g = group).length * 6) % 8;
  if (bits) {
    const flipped = alphabet[idx ^ 1];
    const g2 = parts.map(([h, c], i) => i === last ? h + c.slice(0, -1) + flipped : h + c).join(' ');
    assert.equal(ok(g2), false, 'non-zero trailing bits are refused');
  }
  // A padded varint (t written as a non-minimal varint) inside a re-encoded group.
  d.context.__g = group;
  const bytes = Array.from(d.run('e2eFragGroupOf(__g).bytes'));
  // psk layout: 1, flags, nonce(12), varint t, ct: pad t with one extra 0x80/0x00 pair.
  let p = 14; while (bytes[p] & 128) p++;
  const padded = [...bytes.slice(0, p), bytes[p] | 128, 0, ...bytes.slice(p + 1)];
  d.context.__b = new Uint8Array(padded);
  const re = d.run(`_e2eFragJoin('psk', __b, ${K(plan.id)}, ${plan.n})`);
  assert.equal(ok(re), false, 'a non-minimal varint is refused');
  // And the X3DH offer codec: only the canonical encoding of an offer decodes.
  d.context.__h = { ephemeral_pub: b64(rand(65)), spk_id: 3, note: 'x' };
  const enc = Array.from(d.run(`_e2eFragEncodeEnv('hdr', __h)`));
  d.context.__b = new Uint8Array(enc);
  const id = 'AAAAAAAA';
  const n1 = d.run(`_e2eFragCount('hdr', __b.length, 400)`);
  d.context.__w = d.run(`_e2eFragJoin('hdr', __b, ${K(id)}, ${n1})`);
  assert.equal(JSON.stringify(d.run(`_e2eFragEnvelope(e2eFragGroupOf(__w), 'hdr')`)), JSON.stringify(d.context.__h));
});

// ── REVIEW R4-A 6 ──────────────────────────────────────────────────────────────────────
test('R4-A 6: an offer field that is undefined is left out (the f1 offer still decodes)', () => {
  const d = engine('alice');
  d.context.__h = { ephemeral_pub: b64(rand(65)), spk_id: 3, pq_ct: undefined, note: null };
  const lines = d.run(`_e2eHeaderLines(__h, 'bob', ${K(NET)}, 'f1')`);
  d.context.__w = lines[0];
  const back = d.run(`_e2eFragEnvelope(e2eFragGroupOf(__w), 'hdr')`);
  assert.notEqual(back, null, 'the offer decodes');
  assert.equal(JSON.stringify(back), JSON.stringify(d.context.__h), 'the same object as JSON sees it (undefined left out)');
});

test('R4-A 6: a cutting error spends no Signal ratchet step', async () => {
  const a = engine('alice'), b = engine('bob');
  await signalPair(a, b);
  const before = JSON.stringify(a.context.E2E.dmSessions[key('bob')]);
  // A fragment count the real message cannot fill (the plan's bound was wrong).
  a.context.__f = { f: ['AAAAAAAA', 64] };
  await assert.rejects(a.run(`_e2eEncryptDmWire(${K(key('bob'))}, 'bob', ${K(NET)}, 'short text', false, null, 0, __f)`),
    /fragment count|too short/);
  assert.equal(JSON.stringify(a.context.E2E.dmSessions[key('bob')]), before, 'the session (Ns, chain key) is unchanged');
  // The next message still opens on the peer with no skipped key.
  const { wires } = await typed(a, 'bob', 'hello after the error');
  assert.equal((await receive(b, 'alice', wires[0])).plaintext, 'hello after the error');
  assert.equal(b.context.E2E.dmSessions[key('alice')].Nr, 1);
  assert.deepEqual(Object.keys(b.context.E2E.dmSessions[key('alice')].skipped || {}), []);
});

// ── REVIEW R4-C M5: older versions ─────────────────────────────────────────────────────
test('M5: a contact seen sending authenticated untagged v3 pieces (0.5.48) gets long messages as v3 pieces it can read', async () => {
  const alice = engine('alice'), bob = engine('bob');
  await signalPair(alice, bob);
  // Nothing known yet: f1, and a one-time line about older versions.
  const first = await typed(alice, 'bob', LONG.repeat(10));
  assert.match(first.wires[0], /^\[e2edm2\]~f1\./, 'unknown contact: f1');
  assert.equal(alice.notices.filter(n => /0\.5\.48 or older/.test(n.text)).length, 1, 'told once');
  assert.equal((await receive(bob, 'alice', first.wires[0])).plaintext, LONG.repeat(10));
  await typed(alice, 'bob', LONG.repeat(10));
  assert.equal(alice.notices.filter(n => /0\.5\.48 or older/.test(n.text)).length, 1, 'only once');
  // bob runs 0.5.48: a long message from him arrives as authenticated v3 pieces (untagged id).
  for (const [i, s] of [['AAAAAAAAAAAA', 0, 2], ['AAAAAAAAAAAA', 1, 2]].entries()) {
    bob.context.__s = s;
    const env = await bob.run(`_e2eEncryptAndCommit(${K(key('alice'))}, 'old piece ${i} ', false, null, __s)`);
    assert.equal((await receive(alice, 'bob', '[e2edm2]' + btoa(JSON.stringify(env)))).plaintext, `old piece ${i} `);
  }
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'old');
  // Now alice's long message goes as v3 pieces, every piece within the line budget.
  const text = LONG.repeat(10);
  const out = await typed(alice, 'bob', text);
  assert.ok(out.wires.length > 2, `${out.wires.length} pieces`);
  const budget = alice.run(`_e2eWireBudget('bob', ${K(NET)})`);
  for (const w of out.wires) {
    assert.ok(w.startsWith('[e2edm2]') && !w.includes('~f1.'), 'a one-line v3 piece');
    assert.ok(w.length <= budget);
  }
  const ids = new Set(out.wires.map(w => v3Of(w)[0]));
  assert.equal(ids.size, 1);
  assert.ok([...ids][0].endsWith('cIRCf1'), 'tagged as from a CryptIRC that reads f1');
  assert.equal(alice.notices.filter(n => /uses an older CryptIRC/.test(n.text)).length, 1, 'the sender is told once why');
  // This version reads them (joined by the authenticated piece id in app.js) ...
  const shown = [];
  for (const w of out.wires) shown.push((await receive(bob, 'alice', w)).plaintext);
  assert.equal(joinPieces(shown), text);
  // ... and so does the real 0.5.48 engine.
  if (OLD) {
    const a2 = engine('alice'), old = engine('bob', { src: OLD });
    await signalPair(a2, old);
    a2.context.__env = null;
    for (const s of [['BBBBBBBBBBBB', 0, 2], ['BBBBBBBBBBBB', 1, 2]]) {   // what 0.5.48 sends
      old.context.__s = s;
      const env = await old.run(`_e2eEncryptAndCommit(${K(key('alice'))}, 'x ', false, null, __s)`);
      await receive(a2, 'bob', '[e2edm2]' + btoa(JSON.stringify(env)));
    }
    assert.equal(await fmtOf(a2, 'dm', key('bob')), 'old');
    const o = await typed(a2, 'bob', text);
    const got = [];
    for (const w of o.wires) got.push((await receive(old, 'alice', w)).plaintext);
    assert.equal(joinPieces(got), text, 'CryptIRC 0.5.48 reads every piece');
  }
});

test('M5: new evidence wins; forged, replayed and tagged pieces never make up-to-date peers fall back', async () => {
  const alice = engine('alice'), bob = engine('bob');
  await signalPair(alice, bob);
  // An old piece from bob (0.5.48), kept by an attacker for a later replay.
  bob.context.__s = ['CCCCCCCCCCCC', 0, 2];
  const oldPiece = '[e2edm2]' + btoa(JSON.stringify(await bob.run(`_e2eEncryptAndCommit(${K(key('alice'))}, 'old ', false, null, __s)`)));
  await receive(alice, 'bob', oldPiece);
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'old');
  // bob updates: his long message (f1) → new.
  const up = await typed(bob, 'alice', LONG.repeat(10));
  assert.match(up.wires[0], /~f1\./);
  await receive(alice, 'bob', up.wires[0]);
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'new', 'the latest authenticated evidence wins');
  // The replayed old piece does not open (its key is spent): no fallback.
  assert.doesNotMatch(String((await receive(alice, 'bob', oldPiece)).plaintext), /^old $/);
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'new', 'a replay teaches nothing');
  // A forged untagged v3 piece (someone without the session) does not open either.
  const mallory = engine('bob');
  const carol = engine('alice');
  await signalPair(carol, mallory);   // unrelated keys
  mallory.context.__s = ['DDDDDDDDDDDD', 0, 2];
  const forged = '[e2edm2]' + btoa(JSON.stringify(await mallory.run(`_e2eEncryptAndCommit(${K(key('alice'))}, 'forged ', false, null, __s)`)));
  const fr = await receive(alice, 'bob', forged);
  assert.notEqual(fr.plaintext, 'forged ');
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'new', 'a forgery teaches nothing');
  // Two up-to-date peers: even if alice wrongly sent v3 pieces, they are tagged, so bob learns
  // "new" from them — never "older" — and the two never lock each other into v3.
  alice.run(`_e2eFmtNote('dm', ${K(NET)}, ${K(key('bob'))}, null, 'old')`); await settle();
  const v3 = await typed(alice, 'bob', LONG.repeat(10));
  assert.ok(v3.wires.length > 2 && !v3.wires[0].includes('~f1.'));
  for (const w of v3.wires) await receive(bob, 'alice', w);
  assert.equal(await fmtOf(bob, 'dm', key('alice')), 'new', 'tagged pieces count as new');
  const back = await typed(bob, 'alice', LONG.repeat(10));
  assert.match(back.wires[0], /~f1\./, 'bob still answers in f1');
  await receive(alice, 'bob', back.wires[0]);
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'new', 'and alice is back to f1 with his next long message');
});

test('M5: a long FIRST message to a contact not known to read f1 sets the session up on an older CryptIRC (legacy offer, v3 pieces)', async () => {
  const alice = engine('alice'), bob = engine('bob');
  await signalPair(alice, bob);
  const offer = { ephemeral_pub: b64(rand(65)), sender_ik: b64(rand(65)), spk_id: 1, used_otpk_id: 2, offer_time: 1765000000 };
  const pending = () => { alice.context.E2E.dmSessions[key('bob')].x3dhPending = offer; alice.run('delete E2E._hdrSent'); };
  pending();
  alice.sends.length = 0;
  const text = LONG.repeat(10);
  const out = await typed(alice, 'bob', text);
  const hdr = alice.sends.filter(m => /PRIVMSG bob :\[e2ex3dh\]/.test(m.raw || ''));
  assert.ok(hdr.length > 1, 'offer lines were queued');
  assert.ok(hdr.every(m => !m.raw.includes('~f1.')), 'legacy offer lines (0.5.48 reads them)');
  // An older CryptIRC sets the session up only with a message it can open: v3 pieces.
  assert.ok(out.wires.length > 1 && out.wires.every(w => !w.includes('~f1.')), 'the first message goes as v3 pieces');
  const shown = [];
  for (const w of out.wires) shown.push((await receive(bob, 'alice', w)).plaintext);
  assert.equal(joinPieces(shown), text);
  assert.equal(alice.notices.filter(n => /0\.5\.48 or older/.test(n.text)).length, 0, 'readable by every version: no warning');
  // Once bob is known to read f1, the compact f1 offer is used.
  await receive(alice, 'bob', (await typed(bob, 'alice', LONG.repeat(10))).wires[0]);
  pending();
  alice.sends.length = 0;
  await typed(alice, 'bob', LONG.repeat(10));
  const f1 = alice.sends.filter(m => /PRIVMSG bob :\[e2ex3dh\]/.test(m.raw || ''));
  assert.equal(f1.length, 1);
  assert.match(f1[0].raw, /\[e2ex3dh\]~f1\./);
});

// A shared-key conversation (#lab, network-bound key) on `d`.
async function pskDevice(nick, raw, src = ENGINE) {
  const d = engine(nick, { src });
  const aes = await webcrypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  d.context.__aes = aes;
  d.run(`E2E.channelKeys = { '#lab': __aes }; E2E._chanKeyGen = { '#lab': 1 }; _e2ePskIds.set(__aes, 'kid1');
    _e2ePskKeyCurrent = () => true;`);
  return d;
}
const pskSend = (d, from, text, piece) => { d.context.__t = text; d.context.__s = piece;
  return d.run(`channelEncrypt('#lab', __t, ${K(from)}, false, ${K(NET)}, __s)`); };
async function pskReceive(d, from, wire) {
  d.context.__w = wire;
  const r = await d.run(`channelDecryptEx('#lab', __w, ${K(from)}, { conn_id: ${K(NET)}, recipient: '#lab' })`);
  await settle();
  return r;
}

test('M5: a shared-key channel with a member on 0.5.48 gets long messages as v3 pieces; forged, replayed and own lines do not count', async () => {
  const raw = rand(32);
  const alice = await pskDevice('alice', raw), carol = await pskDevice('carol', raw);
  // Unknown: f1 and a one-time line that warns about older members (never "turn encryption off").
  const f1 = await typed(alice, '#lab', LONG.repeat(10), 'psk');
  assert.match(f1.wires[0], /^sd8~~f1\./);
  const hint = alice.notices.filter(n => /0\.5\.48 or older/.test(n.text));
  assert.equal(hint.length, 1);
  assert.match(hint[0].text, /never to turn encryption off/);
  // A forged untagged v3 piece (another key) and this account's own lines teach nothing.
  const mallory = await pskDevice('mallory', rand(32));
  assert.ok((await pskReceive(alice, 'carol', await pskSend(mallory, 'carol', 'forged ', ['EEEEEEEEEEEE', 0, 2])))?.authFailed);
  await pskReceive(alice, 'alice', await pskSend(carol, 'alice', 'self ', ['FFFFFFFFFFFF', 0, 2]));
  assert.equal(await fmtOf(alice, 'psk', '#lab'), null);
  // carol (0.5.48) posts a long message: authenticated, admitted, untagged pieces.
  const piece = await pskSend(carol, 'carol', 'carol old ', ['GGGGGGGGGGGG', 0, 2]);
  assert.equal((await pskReceive(alice, 'carol', piece)).pt, 'carol old ');
  assert.equal(await fmtOf(alice, 'psk', '#lab'), 'old');
  const text = LONG.repeat(10);
  const out = await typed(alice, '#lab', text, 'psk');
  assert.ok(out.wires.length > 2, `${out.wires.length} pieces`);
  for (const w of out.wires) {
    assert.ok(w.startsWith('sd8~') && !w.includes('~f1.'));
    assert.equal(JSON.parse(atob(w.slice(4))).v, 3);
    assert.ok(v3Of(w)[0].endsWith('cIRCf1'));
  }
  assert.equal(alice.notices.filter(n => /Someone in #lab uses an older CryptIRC/.test(n.text)).length, 1);
  // A member on this version reads them ...
  const reader = await pskDevice('dave', raw);
  const got = [];
  for (const w of out.wires) got.push((await pskReceive(reader, 'alice', w)).pt);
  assert.equal(joinPieces(got), text);
  // ... and so does the real 0.5.48 engine.
  if (OLD) {
    const old = await pskDevice('erin', raw, OLD);
    const seen = [];
    for (const w of out.wires) seen.push((await pskReceive(old, 'alice', w))?.pt);
    assert.equal(joinPieces(seen), text, 'CryptIRC 0.5.48 reads every piece');
  }
  // carol updates and posts a long message (f1): no member is older any more → f1 again.
  carol.context.__t = LONG.repeat(10);
  const plan = carol.run(`_e2ePlan(__t, 'psk', 300)`);
  const g = await pskSend(carol, 'carol', LONG.repeat(10), { f: [plan.id, plan.n] });
  assert.equal((await pskReceive(alice, 'carol', g)).pt, LONG.repeat(10));
  assert.equal(await fmtOf(alice, 'psk', '#lab'), 'new');
  // The replay of carol's old piece is refused by the durable admission: it teaches nothing.
  assert.equal((await pskReceive(alice, 'carol', piece)).replay, true);
  assert.equal(await fmtOf(alice, 'psk', '#lab'), 'new');
  assert.match((await typed(alice, '#lab', text, 'psk')).wires[0], /^sd8~~f1\./);
});

test('M5: a channel member\'s "older" evidence expires (members leave); a DM contact\'s does not', async () => {
  const raw = rand(32);
  const alice = await pskDevice('alice', raw), carol = await pskDevice('carol', raw);
  await pskReceive(alice, 'carol', await pskSend(carol, 'carol', 'old ', ['HHHHHHHHHHHH', 0, 2]));
  alice.run(`_e2eFmtNote('dm', ${K(NET)}, ${K(key('bob'))}, null, 'old')`); await settle();
  assert.equal(await fmtOf(alice, 'psk', '#lab'), 'old');
  alice.run('{ const real = Date.now; Date.now = () => real() + 61 * 24 * 3600e3; }');
  assert.notEqual(await fmtOf(alice, 'psk', '#lab'), 'old', 'after 60 days without another one');
  assert.equal(await fmtOf(alice, 'dm', key('bob')), 'old');
});

test('M5 source: evidence only from authenticated live receives; offer form follows the evidence', () => {
  const body = name => { const at = ENGINE.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm')); return ENGINE.slice(at, ENGINE.indexOf('\n}', at) + 2); };
  const decrypt = body('channelDecryptEx');
  const note = decrypt.indexOf("_e2eFmtNote('psk'"), accepted = decrypt.indexOf("if (status !== 'accepted') return {storage:status};");
  assert.ok(accepted > 0 && note > accepted, 'shared key: only after the durable live admission accepted it');
  const incoming = body('e2eDecryptIncoming');
  for (const m of incoming.matchAll(/_e2eFmtNoteDm\(/g)) {
    const line = incoming.slice(incoming.lastIndexOf('\n', m.index), incoming.indexOf('\n', m.index));
    assert.match(line, /if \(liveReceive\) \{ _e2eNoteAuthHost/, 'Signal: next to the authenticated live receive only');
  }
  // 0.5.49: or (the compact f1 offer) when the contact's key answer said its CryptIRC reads f1,
  // unless (FB2-5-4) the contact's own messages showed an older CryptIRC.
  assert.match(body('e2eEncryptOutgoing'), /_e2eSendHeader\(target,session,cid,\(frag && readsF1 === 'new'\) \|\| \(knownFmt !== 'old' && _e2eOfferReadsF1\(k,session\)\) \? 'f1' : 'legacy'\)/);
});
