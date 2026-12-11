// DSE fixer A: split-message integrity (v3 wire), ratchet replay, forged-envelope cost,
// line budget and nick-change aliasing. Offline: the shipped static/e2e.js (whole file) and
// the row-joining helpers of static/app.js run in node vm contexts with disposable
// WebCrypto keys and stubs for the page (no server, browser, network or user data).
// Usage: node scripts/test-e2e-dse-A.mjs [path/to/e2e.js] [path/to/app.js]
// (the paths let the same checks run against an older tree to show what they catch).
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));

function engine() {
  const store = new Map();
  const notices = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, currentUser: 'alice', structuredClone,
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => 'alice', wsend: () => true,
    sysMsg: (...args) => notices.push(args), _isServiceNick: () => false, _dmTarget: n => n,
    updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  // Commits stay in memory (no server): the installed session is what was saved.
  context.saveSession = async (nick, session) => { context.E2E.dmSessions[nick] = session; };
  context._e2eWriteDeviceSession = async () => {};
  return { run, context, notices };
}

// A sending and a receiving ratchet that share one chain (the receiver already knows the
// sender's ratchet key), bound to the same identity AD — the state after a key exchange.
async function ratchetPair(e) {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const dh = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)));
  const ck = b64(rand(32)), identityAD = b64(rand(64));
  e.context.E2E.dmSessions[key('bob')] = { nick: key('bob'), RK: b64(rand(32)), CKs: ck, CKr: null, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: dh, priv: '{}' }, DHr: dh.replace(/^B./, 'BA'), identityAD, skipped: {}, isInitiator: true };
  e.context.E2E.dmSessions[key('alice')] = { nick: key('alice'), RK: b64(rand(32)), CKs: null, CKr: ck, Ns: 0, Nr: 0, PN: 0,
    DHs: { pub: dh.replace(/^B./, 'BB'), priv: '{}' }, DHr: dh, identityAD, skipped: {}, isInitiator: false };
}
const dmWire = env => '[e2edm2]' + btoa(JSON.stringify(env));
const envOf = wire => JSON.parse(atob(wire.slice('[e2edm2]'.length)));

// ─── DSE-4-1 + DSE-6-6: v3 split messages ────────────────────────────────────────────
test('v3 Signal pieces bind message id, index and count: a moved, changed or removed descriptor fails', async () => {
  const e = engine();
  await ratchetPair(e);
  e.context.__text = 'Do NOT transfer any funds today. '.repeat(14);
  const pieces = e.run(`_e2ePieces(__text, 'dm', 330)`);
  assert.ok(pieces.length >= 3, 'a long message is split');
  assert.equal(pieces.join('').replaceAll('⁣', ''), e.context.__text, 'pieces join back exactly');
  const id = e.run('_e2eNewPieceId()');
  assert.match(id, /^[A-Za-z0-9+/]{12}$/);
  const wires = [];
  for (const [i, p] of pieces.entries()) {
    e.context.__p = p; e.context.__s = [id, i, pieces.length];
    wires.push(dmWire(await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, __p, false, null, __s)`)));
  }
  for (const w of wires) assert.ok(w.length <= 330, `piece line fits the budget (${w.length})`);
  const open = async env => { e.context.__env = env; return e.run(`_ratchetDecryptInner(${JSON.stringify(key('alice'))}, __env)`); };
  const tamper = async (wire, edit) => {
    const env = envOf(wire); edit(env);
    const before = JSON.stringify(e.context.E2E.dmSessions[key('alice')]);
    await assert.rejects(open(env));
    assert.equal(JSON.stringify(e.context.E2E.dmSessions[key('alice')]), before, 'a forgery leaves the ratchet untouched');
  };
  await tamper(wires[0], env => { env.s[1] = 1; });                 // moved
  await tamper(wires[0], env => { env.s[0] = 'AAAAAAAAAAAA'; });    // other message
  await tamper(wires[0], env => { env.s[2] = 2; });                 // truncated count
  await tamper(wires[0], env => { delete env.s; });                 // passed off as a one-line message
  const texts = [];
  for (const w of wires) texts.push(await open(envOf(w)));
  assert.deepEqual(texts, JSON.parse(JSON.stringify(pieces)), 'genuine pieces open in order');
  for (const [i, w] of wires.entries()) {
    assert.deepEqual({ ...e.run(`e2ePieceOf(${JSON.stringify(w)})`) }, { id, i, n: pieces.length });
  }
  // A message that fits one line keeps the v2 wire (older CryptIRC can read it).
  assert.equal(e.run(`JSON.stringify(_e2ePieces('short', 'dm', 330))`), '["short"]');
  const single = dmWire(await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, 'short', false, null, null)`));
  assert.equal(envOf(single).s, undefined);
  assert.equal(e.run(`e2ePieceOf(${JSON.stringify(single)})`), null);
  assert.equal(await open(envOf(single)), 'short');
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
const pskEnv = wire => JSON.parse(atob(wire.slice(4)));
const pskWire = env => 'sd8~' + btoa(JSON.stringify(env));

test('v3 shared-key pieces bind message id, index and count into the AEAD', async () => {
  const { e, enc, dec } = await pskEngine();
  const id = e.run('_e2eNewPieceId()');
  const wire = await enc('first half of the message ', [id, 0, 2]);
  const env = pskEnv(wire);
  assert.equal(env.v, 3);
  assert.deepEqual(env.s, [id, 0, 2]);
  const ok = await dec(wire);
  assert.equal(ok.pt, 'first half of the message ');
  assert.equal(ok.verified, true);
  assert.deepEqual({ ...e.run(`e2ePieceOf(${JSON.stringify(wire)})`) }, { id, i: 0, n: 2 });
  for (const edit of [s => { s[1] = 1; }, s => { s[0] = 'BBBBBBBBBBBB'; }, s => { s[2] = 3; }]) {
    const forged = pskEnv(await enc('x', [id, 0, 2])); edit(forged.s);
    assert.equal((await dec(pskWire(forged)))?.pt, undefined, 'a changed descriptor does not open');
  }
  const stripped = pskEnv(await enc('y', [id, 0, 2])); delete stripped.s;
  assert.equal((await dec(pskWire(stripped)))?.pt, undefined, 'v3 without its descriptor is refused');
  const downgraded = pskEnv(await enc('z', [id, 0, 2])); downgraded.v = 2; delete downgraded.s;
  assert.equal((await dec(pskWire(downgraded)))?.pt, undefined, 'a v3 piece cannot pass as a v2 line');
  const one = await enc('one line', null);
  assert.equal(pskEnv(one).v, 2, 'a one-line message keeps the v2 wire');
  assert.equal((await dec(one)).pt, 'one line');
});

// The app.js row-joining helpers, run on rows made from real wires.
function joiner(engineCtx) {
  const pick = name => {
    const m = new RegExp(`\\n(?:const |function )${name}\\b`).exec(APP);
    if (!m) return '';
    const start = m.index + 1;
    if (APP.startsWith('const ', start)) return APP.slice(start, APP.indexOf(';\n', start) + 2);
    let depth = 0;
    for (let i = APP.indexOf('{', start); i < APP.length; i++) {
      if (APP[i] === '{') depth++;
      else if (APP[i] === '}' && --depth === 0) return APP.slice(start, i + 1) + '\n';
    }
    throw new Error('unbalanced ' + name);
  };
  const ctx = vm.createContext({ e2ePieceOf: w => engineCtx.e2ePieceOf(w), _pskSendParts: new WeakMap(), _pskContext: () => null });
  vm.runInContext(['_CONT_MARK', '_contPieces', '_contReady', '_contPiece', '_contJoinable', '_CONT_SKIP_MAX', '_contChat', '_contWirePiece', '_contSkippable',
    '_contCollect', '_contMerge'].map(pick).join(''), ctx);
  return code => vm.runInContext(code, ctx);
}

test('rows join only into whole, in-order messages with one authenticated id (no forged composites)', async () => {
  const { e, enc } = await pskEngine();
  const join = joiner(e.context);
  const now = 1765000000;
  const message = async (id, parts) => Promise.all(parts.map((p, i) => enc(p, [id, i, parts.length])));
  // As the splitter cuts them: every piece but the last ends with the invisible marker.
  const X = ['Meet me at the bank \u2063', 'at noon. Bring \u2063', 'the documents.'];
  const Y = ['Do NOT transfer \u2063', 'any funds today \u2063', 'without calling me.'];
  const whole = parts => parts.join('').replaceAll('\u2063', '');
  const xw = await message(e.run('_e2eNewPieceId()'), X), yw = await message(e.run('_e2eNewPieceId()'), Y);
  const row = (text, wire, extra = {}) => ({ ts: now, from: 'bob', kind: 'privmsg', encrypted: true, text,
    _pskHistoryWire: wire, _pskHistoryState: 'ready', ...extra });
  // What the chat shows: one row per message (status lines between pieces after it).
  const collect = rows => JSON.parse(join(`(() => { const buf = ${JSON.stringify(rows)}, out = [];
    for (let i = 0; i < buf.length; i++) { const { parts, skipped, last } = _contCollect(buf, i);
      out.push(parts.length > 1 ? _contMerge(parts).text : buf[i].text, ...skipped.map(m => m.text)); i = last; }
    return JSON.stringify(out); })()`));
  // Genuine message, also with status lines between its pieces.
  assert.deepEqual(collect(X.map((t, i) => row(t, xw[i]))), [whole(X)]);
  assert.deepEqual(collect([row(X[0], xw[0]), { ts: now, kind: 'join', text: 'carol joined' }, row(X[1], xw[1]),
    { ts: now, kind: 'quit', text: 'dave quit' }, row(X[2], xw[2])]), [whole(X), 'carol joined', 'dave quit']);
  // The audit's attack: the delivery path mixes pieces of two messages of the same sender.
  assert.deepEqual(collect([row(X[0], xw[0]), row(Y[1], yw[1]), row(Y[2], yw[2])]), [X[0], Y[1], Y[2]]);
  assert.deepEqual(collect([row(X[0], xw[0]), row(X[1], xw[1]), row(Y[2], yw[2])]), [X[0], X[1], Y[2]]);
  // Truncated (last piece withheld), reordered, repeated: shown as separate pieces.
  assert.deepEqual(collect([row(Y[0], yw[0]), row(Y[1], yw[1])]), [Y[0], Y[1]]);
  assert.deepEqual(collect([row(Y[0], yw[0]), row(Y[2], yw[2]), row(Y[1], yw[1])]), [Y[0], Y[2], Y[1]]);
  assert.deepEqual(collect([row(Y[0], yw[0]), row(Y[1], yw[1]), row(Y[1], yw[1]), row(Y[2], yw[2])]), [Y[0], Y[1], Y[1], Y[2]]);
  // Another sender's line, a refused or locked piece, or a different sender label breaks it.
  assert.deepEqual(collect([row(X[0], xw[0]), row(X[1], xw[1], { from: 'mallory' }), row(X[2], xw[2])]), X);
  assert.deepEqual(collect([row(X[0], xw[0]), row(X[1], xw[1], { _pskHistoryState: 'needs-key' }), row(X[2], xw[2])]), X);
  // R3-C: the other person's line between two pieces (a reply typed while they arrived, their
  // CryptIRC's automatic notice) is shown after the joined message; it joins nothing itself.
  const carol = (text, kind = 'privmsg') => ({ ts: now, from: 'carol', kind, text });
  assert.deepEqual(collect([row(X[0], xw[0]), carol('carol replies'), row(X[1], xw[1]), carol('carol auto notice', 'notice'), row(X[2], xw[2])]),
    [whole(X), 'carol replies', 'carol auto notice']);
  // … but not a line from the sender itself, another message's piece, or more than the limit.
  assert.deepEqual(collect([row(X[0], xw[0]), { ts: now, from: 'bob', kind: 'privmsg', text: 'bob again' }, row(X[1], xw[1]), row(X[2], xw[2])]),
    [X[0], 'bob again', X[1], X[2]]);
  assert.deepEqual(collect([row(X[0], xw[0]), row(Y[0], yw[0], { from: 'carol' }), row(X[1], xw[1]), row(X[2], xw[2])]),
    [X[0], Y[0], X[1], X[2]]);
  const many = [1, 2, 3, 4, 5].map(n => carol('line ' + n));
  assert.deepEqual(collect([row(X[0], xw[0]), ...many, row(X[1], xw[1]), row(X[2], xw[2])]),
    [X[0], ...many.map(m => m.text), X[1], X[2]]);
  // Older (v2) pieces: an end marker and the server's timestamps only — never merged.
  const legacy = [await enc('old first half⁣', null), await enc('old second half', null)];
  assert.deepEqual(collect([row('old first half⁣', legacy[0]), row('old second half', legacy[1])]),
    ['old first half⁣', 'old second half']);
});

test('Signal rows join the same way; this device\'s own multi-line send row is never taken for a piece', async () => {
  const e = engine();
  await ratchetPair(e);
  const join = joiner(e.context);
  const id = e.run('_e2eNewPieceId()');
  const parts = ['https://example.com/a-very-long-link-', 'that-was-split-across-lines'];
  const wires = [];
  for (const [i, p] of parts.entries()) { e.context.__p = p; e.context.__s = [id, i, 2];
    wires.push(dmWire(await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, __p, false, null, __s)`))); }
  const row = (text, wire, extra = {}) => ({ ts: 1, from: 'bob', kind: 'privmsg', encrypted: true, text,
    _dmHistoryWire: wire, _dmHistoryState: 'ready', ...extra });
  join(`globalThis.__buf = ${JSON.stringify([row(parts[0], wires[0]), row(parts[1], wires[1])])}`);
  assert.equal(join('_contCollect(__buf, 0).parts.length'), 2);
  assert.equal(join('_contMerge(_contCollect(__buf, 0).parts).text'), parts.join(''));
  join(`globalThis.__buf = ${JSON.stringify([row(parts.join(''), wires[0], { _signalParts: 2 }), row(parts[1], wires[1])])}`);
  assert.equal(join('_contCollect(__buf, 0).parts.length'), 1, 'a whole-message row is not piece 0');
  join(`globalThis.__buf = ${JSON.stringify([row(parts[0], wires[0], { _dmHistoryState: 'pending' }), row(parts[1], wires[1])])}`);
  assert.equal(join('_contCollect(__buf, 0).parts.length'), 1, 'an unopened piece joins nothing');
});

test('the live row joiner completes a message only on its last piece (no partial or heuristic joins)', () => {
  const start = APP.indexOf('function appendMsgRow(');
  const body = APP.slice(start, APP.indexOf('\nfunction ', start + 10));
  assert.ok(/_contPiece\(msg\)/.test(body) && /_piece\.i===_piece\.n-1/.test(body), 'joins on the authenticated last piece');
  assert.ok(!/gap<=120|endsWith\(_CONT_MARK\)/.test(APP.slice(APP.indexOf('function _contJoinable('), APP.indexOf('function _contCollect('))),
    'no marker / timestamp heuristic');
});

// ─── DSE-2-4: the 512-byte line budget, exact also for v3 pieces ─────────────────────
test('every encrypted line fits what IRC relays (512 bytes with a 128-byte user@host), v3 pieces included', async () => {
  const e = engine();
  await ratchetPair(e);
  const { enc } = await pskEngine();
  for (const [nickLen, targetLen] of [[9, 4], [16, 16], [30, 30], [12, 50], [63, 50]]) {
    e.context.getNick = () => 'n'.repeat(nickLen);
    const target = 't'.repeat(targetLen);
    const budget = e.run(`_e2eWireBudget(${JSON.stringify(target)}, ${JSON.stringify(NET)})`);
    // Exactly the server's fit_outgoing_line worst case: no floor above it.
    assert.equal(budget, 512 - 153 - Math.max(nickLen, 9) - targetLen);
    for (const kind of ['dm', 'psk']) {
      const piece = e.run(`_e2eMaxPlain('${kind}', ${budget})`), whole = e.run(`_e2eMaxPlain('${kind}', ${budget}, true)`);
      assert.ok(piece >= 8 && whole >= piece, `${kind} ${nickLen}/${targetLen}: usable pieces (${piece}/${whole})`);
      // Real lines at the limits: 6-digit ratchet counters, 2-digit piece index/count.
      const text = 'é'.repeat(Math.floor(piece / 2)) + 'x'.repeat(piece % 2);
      let line;
      if (kind === 'dm') {
        const env = { h: { d: 'B'.repeat(88), p: 999999, n: 999999 }, s: ['AAAAAAAAAAAA', 98, 99], c: b64(rand(28 + piece)) };
        line = dmWire(env);
        const one = dmWire({ h: env.h, c: b64(rand(28 + whole)) });
        assert.ok(one.length <= Math.max(budget, e.run(`_e2eWireLen('dm', ${whole})`)));
      } else {
        line = await enc(text, ['AAAAAAAAAAAA', 98, 99]);
      }
      const formula = e.run(`_e2eWireLen('${kind}', ${piece}, 2)`);
      assert.ok(line.length <= formula, `${kind}: formula ${formula} covers the real line ${line.length}`);
      assert.ok(formula - line.length < 12, `${kind}: and is tight (${formula} vs ${line.length})`);
      // Fits the worst case; only when not even a short piece could fit it (very long
      // names) the RFC user@host the server assumes is used — the server refuses, never cuts.
      const room = e.run(`_e2eWireLen('${kind}', 24, 2)`) <= budget ? budget : budget + 53;
      assert.ok(line.length <= room, `${kind} ${nickLen}/${targetLen}: ${line.length} <= ${room}`);
      if (room === budget) assert.ok(1 + nickLen + 1 + 138 + ' PRIVMSG '.length + targetLen + 2 + line.length + 2 <= 512);
    }
  }
});

// ─── DSE-2-1 + DSE-1-3: a recorded old offer never replaces the live session ────────────
async function establishFixture() {
  const e = engine();
  const nk = key('bob');
  e.run(`E2E.trustStore[${JSON.stringify(nk)}] = { fingerprint: 'fp-bob' }; E2E.state.dm[${JSON.stringify(nk)}] = { on: 1, n: 1 };`);
  const calls = [];
  e.context._e2eVerifyOffer = async () => true;
  // FBL-1-2: an offer without a signed date is refused now; these synthetic offers carry no
  // signatures at all, and the date is not what these tests are about.
  e.context._e2eOfferTimeCheck = async () => '';
  e.context.computeIdentityFingerprint = async () => 'fp-bob';
  e.context.e2eCheckTrust = async () => ({ status: 'ok', pin: 'fp-bob' });
  e.context.x3dhRespond = async header => { calls.push(header.ephemeral_pub); throw new Error('REACHED x3dhRespond'); };
  const eph = () => b64(rand(65));
  const offer = (ephemeral, extra = {}) => ({ sender_ik: 'IK', sender_sign_ik: 'SIK', ephemeral_pub: ephemeral, spk_id: 1,
    used_otpk_id: null, sender_sign_sig: 'sig', ...extra });
  const establish = header => { e.context.__h = header;
    return e.run(`_e2eEstablishInner('bob', __h, { connId: ${JSON.stringify(NET)}, peerKey: ${JSON.stringify(nk)}, envelope: { h: {}, c: '' } })`); };
  return { e, nk, calls, eph, offer, establish };
}

test('offers that established earlier sessions stay refused past the 32-offer window', async () => {
  const { e, nk, calls, eph, offer, establish } = await establishFixture();
  // 40 successive responder sessions, each built from the previous one (ratchetInitRecv).
  const offers = Array.from({ length: 40 }, eph);
  let previous = null;
  for (const o of offers) {
    e.context.__prev = previous; e.context.__o = o;
    previous = await e.run(`ratchetInitRecv(${JSON.stringify(nk)}, new Uint8Array(64), 'IK', new Uint8Array(64), __o,
      { pub: 'SPK', priv: {} }, { previous: __prev, theirSignPub: 'SIK' })`);
  }
  previous.connId = null;
  e.context.E2E.dmSessions[nk] = previous;
  assert.ok(!previous.priorEstablishEphs.includes(offers[0]), 'the first offer left the 32-offer window');
  const r = await establish(offer(offers[0]));
  assert.equal(r.why, 'replayed');
  assert.deepEqual(calls, [], 'refused before any key agreement');
  // A fresh offer is not affected.
  await assert.rejects(establish(offer(eph())), /REACHED/);
});

test('a chat closed and reopened still refuses offers from before the close', async () => {
  const { e, nk, calls, eph, offer, establish } = await establishFixture();
  const old = eph();
  e.context.__o = old;
  const before = await e.run(`ratchetInitRecv(${JSON.stringify(nk)}, new Uint8Array(64), 'IK', new Uint8Array(64), __o,
    { pub: 'SPK', priv: {} }, { previous: null, theirSignPub: 'SIK' })`);
  e.context.E2E.dmSessions[nk] = before;
  // /encrypt off: the session is dropped, the chat's authenticated setting turns off.
  e.context._e2eDevSessPut = async () => undefined;
  await e.run(`_e2eDropSession(${JSON.stringify(nk)})`);
  e.run(`_e2eStateSetDm(${JSON.stringify(nk)}, false, true)`);
  assert.ok(e.run(`E2E.state.dm[${JSON.stringify(nk)}].so`).includes(old.slice(2, 18)));
  // A second device's copy of the settings merges without losing it.
  e.context.__other = { v: 1, seq: 9, trust: {}, ch: {}, dm: { [nk]: { on: 0, n: 7 } } };
  e.run('_e2eMergeStateInto(E2E.state, __other)');
  assert.ok(e.run(`E2E.state.dm[${JSON.stringify(nk)}].so`).includes(old.slice(2, 18)));
  // /encrypt on again: a new initiator session with no predecessor.
  e.run(`_e2eStateSetDm(${JSON.stringify(nk)}, true, true)`);
  const fresh = await e.run(`ratchetInitSend(${JSON.stringify(nk)}, new Uint8Array(64), 'SPK', 'IK', 'AD',
    { x3dhHeader: { ephemeral_pub: ${JSON.stringify(eph())} }, theirSignPub: 'SIK' })`);
  assert.equal(fresh.priorEstablishEphs.length, 0, 'the old window is empty after a reopen');
  fresh.connId = null; fresh.CKr = 'live'; delete fresh.x3dhPending;
  e.context.E2E.dmSessions[nk] = fresh;
  assert.equal((await establish(offer(old))).why, 'replayed');
  assert.deepEqual(calls, []);
});

// ─── DSE-2-3: forged lines cannot burn CPU without bound or hold off a real restart ─────
test('forged far-ahead envelopes stop costing chain derivations once a minute\'s budget is spent', async () => {
  const e = engine();
  await ratchetPair(e);
  let steps = 0;
  const real = e.context.chainKeyStep;
  e.context.chainKeyStep = async ck => { steps++; return real(ck); };
  const live = e.context.E2E.dmSessions[key('alice')];
  const forged = n => ({ h: { d: live.DHr, p: 0, n }, c: b64(rand(60)) });
  const open = env => { e.context.__env = env; return e.run(`_ratchetDecryptInner(${JSON.stringify(key('alice'))}, __env)`); };
  const costs = [];
  for (let i = 0; i < 8; i++) {
    const before = steps;
    await assert.rejects(open(forged(1999)));
    costs.push(steps - before);
  }
  assert.ok(costs[0] >= 1999, 'the first forgeries are walked (no way to tell before the tag)');
  assert.ok(costs.reduce((a, b) => a + b, 0) <= 4000 + 2000, `the minute's work is bounded (${costs})`);
  assert.deepEqual(costs.slice(-4), [0, 0, 0, 0], `later ones cost nothing (${costs})`);
  // Ordinary traffic is unaffected: a genuine message with a small gap still opens.
  e.context.__p = 'still works';
  for (let i = 0; i < 3; i++) await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, 'lost', false, null, null)`);
  const genuine = await e.run(`_e2eEncryptAndCommit(${JSON.stringify(key('bob'))}, __p, false, null, null)`);
  assert.equal(await open(genuine), 'still works');
});

test('a contact-signed restart is never rate-limited; a dead offer costs no slot and is refused at once', async () => {
  const { e, nk, calls, eph, offer, establish } = await establishFixture();
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const signPub = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', sign.publicKey)));
  const live = { nick: nk, RK: 'rk', CKs: 'x', CKr: 'y', DHr: 'd', DHs: { pub: 'p' }, Ns: 1, Nr: 1, PN: 0, identityAD: 'AD',
    startEph: eph(), theirIdentityPub: 'IK', theirSignPub: signPub, connId: NET, skipped: {}, isInitiator: true };
  e.context.E2E.dmSessions[nk] = live;
  e.run(`E2E._reestablishLog = { [${JSON.stringify(nk)}]: Array(10).fill(Date.now()) }`);
  const fresh = offer(eph(), { sender_sign_ik: signPub });
  assert.equal((await establish(fresh)).why, 'ratelimited', 'an unsigned attempt waits while the budget is spent');
  e.context.__live = live; e.context.__hdr = fresh;
  const data = e.run('_e2eRestartSignatureData(__live, __hdr)');
  fresh.restart_sig = b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sign.privateKey, data)));
  await assert.rejects(establish(fresh), /REACHED/, 'the contact\'s signed restart goes through');
  // A recorded offer whose one-time prekey is gone: no budget slot, and no second key agreement.
  e.run(`E2E._reestablishLog = {}`);
  e.context.x3dhRespond = async header => { calls.push(header.ephemeral_pub); throw new Error('E2E_OTPK_MISSING: gone'); };
  const dead = offer(eph(), { used_otpk_id: 7 });
  const before = calls.length;
  await assert.rejects(establish(dead), /E2E_OTPK_MISSING/);
  await assert.rejects(establish(dead), /E2E_OTPK_MISSING/);
  assert.equal(calls.length - before, 1, 'the second delivery is refused without loading prekeys');
  assert.equal(e.run(`(E2E._reestablishLog[${JSON.stringify(nk)}] || []).length`), 0, 'and it used no slot');
});

// ─── DSE-2-2: nick-change aliasing needs evidence ────────────────────────────────────
test('an encrypted chat follows a nick change only from the user@host its contact wrote from', () => {
  const e = engine();
  e.context.getNick = () => 'me';
  const alice = key('alice');
  e.run(`E2E.trustStore[${JSON.stringify(alice)}] = { fingerprint: 'fp-alice' };
    E2E.dmSessions[${JSON.stringify(alice)}] = { RK: 'rk', CKs: 'x', DHr: 'd' };`);
  const linked = nick => e.run(`_e2eDmKey('${nick}', ${JSON.stringify(NET)})`) === alice;
  // The audit's takeover: someone else holds "alice" (another host) and renames.
  e.run(`e2eOnPeerNick(${JSON.stringify(NET)}, 'alice', 'mallory', '~m@evil.example')`);
  assert.equal(linked('mallory'), false, 'no evidence: the NICK line is not followed');
  // The contact's authenticated messages came from ~a@home.example.
  e.run(`_e2eNoteAuthHost(${JSON.stringify(alice)}, 'alice!~a@home.example')`);
  e.run(`e2eOnPeerNick(${JSON.stringify(NET)}, 'alice', 'mallory2', '~m@evil.example')`);
  assert.equal(linked('mallory2'), false, 'a different user@host is not followed');
  e.run(`e2eOnPeerNick(${JSON.stringify(NET)}, 'alice', 'alice|away', '~a@HOME.example')`);
  assert.equal(linked('alice|away'), true, 'the contact renaming is followed (the feature still works)');
  e.run(`e2eOnPeerNick(${JSON.stringify(NET)}, 'alice|away', 'alice|food', '~a@home.example')`);
  assert.equal(linked('alice|food'), true, 'and again');
  assert.equal(linked('alice|away'), false, 'the nick left behind no longer names the contact');
});
